"""Training model BERT konten website SCAMGUARD (versi yang dibenahi).

Perbaikan dibanding train_bert.py lama:
  * Tidak lagi hardcoded ke 38 data unverified (penyebab accuracy 50% / collapse
    ke satu kelas saja). Membaca training/data/content_dataset.csv yang bersih.
  * Menyertakan URL + Title + Meta Description + Text Content sebagai input
    terstruktur (bukan teks mentah saja).
  * Split terstratifikasi per-DOMAIN (train/val/test) tanpa kebocoran domain.
  * Class-weighted CrossEntropyLoss agar kelas minoritas tidak diabaikan.
  * Warmup + linear LR decay + gradient clipping + gradient accumulation.
  * Early stopping & checkpoint terbaik berdasarkan Macro-F1 validasi.
  * Otomatis memilih model ringan multilingual (`xlm-roberta-base` atau
    `bert-base-multilingual-cased` atau `distilbert-base-multilingual-cased`).
  * Tanpa ketergantungan pandas/scikit-learn (cukup torch + transformers).

Jalankan:
  python training/build_datasets.py
  python training/train_bert.py --model distilbert-base-multilingual-cased --epochs 6
"""
from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import torch
from torch import nn
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_linear_schedule_with_warmup,
)

from common import (
    BACKEND_DIR,
    DATA_DIR,
    LABEL2ID,
    LABELS,
    class_weights,
    evaluate,
    group_split,
    print_report,
    read_csv,
)


def format_sample(r: dict) -> str:
    parts = [
        f"URL: {r.get('url', '')}",
        f"TITLE: {r.get('title', '')}",
        f"DESC: {r.get('meta_description', '')}",
        f"CONTENT: {r.get('text_content', '')[:3000]}",
    ]
    return " | ".join(p for p in parts if p.split(": ", 1)[1].strip())


class ContentDataset(Dataset):
    def __init__(self, rows: list[dict], tokenizer, max_length: int):
        self.texts = [format_sample(r) for r in rows]
        self.labels = [LABEL2ID[r["label"]] for r in rows]
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        enc = self.tokenizer(
            self.texts[idx],
            truncation=True,
            max_length=self.max_length,
            padding="max_length",
            return_tensors="pt",
        )
        return {
            "input_ids": enc["input_ids"].squeeze(0),
            "attention_mask": enc["attention_mask"].squeeze(0),
            "labels": torch.tensor(self.labels[idx], dtype=torch.long),
        }


@torch.no_grad()
def predict_loader(model, loader, device) -> tuple[list[int], list[int]]:
    model.eval()
    y_true, y_pred = [], []
    for batch in loader:
        y_true.extend(batch["labels"].tolist())
        out = model(
            input_ids=batch["input_ids"].to(device),
            attention_mask=batch["attention_mask"].to(device),
        )
        y_pred.extend(out.logits.argmax(dim=1).cpu().tolist())
    return y_true, y_pred


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DATA_DIR / "content_dataset.csv"))
    ap.add_argument("--model", default="distilbert-base-multilingual-cased",
                    help="Model HuggingFace (default ringan & cepat di CPU)")
    ap.add_argument("--out", default=str(BACKEND_DIR / "models" / "bert_content"))
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--batch-size", type=int, default=8)
    ap.add_argument("--grad-accum", type=int, default=2)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--patience", type=int, default=3)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    rows = [r for r in read_csv(Path(args.data)) if r.get("label") in LABEL2ID]
    if len(rows) < 15:
        raise SystemExit(
            f"Data konten terlalu sedikit ({len(rows)} baris). "
            "Jalankan training/collect_website_data.py lalu training/build_datasets.py."
        )

    train, val, test = group_split(rows, "label", "group", ratios=(0.75, 0.125, 0.125), seed=args.seed)
    print("=" * 60)
    print("SCAMGUARD · TRAINING MODEL BERT KONTEN")
    print("=" * 60)
    print(f"Device: {device} | Base model: {args.model}")
    for name, part in (("train", train), ("val", val), ("test", test)):
        counts = {l: sum(1 for r in part if r["label"] == l) for l in LABELS}
        print(f"  {name:<6}{len(part):>5}  {counts}")

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model,
        num_labels=len(LABELS),
        id2label={i: l for i, l in enumerate(LABELS)},
        label2id=LABEL2ID,
    ).to(device)

    train_loader = DataLoader(ContentDataset(train, tokenizer, args.max_length),
                              batch_size=args.batch_size, shuffle=True)
    val_loader = DataLoader(ContentDataset(val, tokenizer, args.max_length),
                            batch_size=args.batch_size, shuffle=False)
    test_loader = DataLoader(ContentDataset(test, tokenizer, args.max_length),
                             batch_size=args.batch_size, shuffle=False)

    weights = torch.tensor(class_weights([LABEL2ID[r["label"]] for r in train], len(LABELS)), device=device)
    loss_fn = nn.CrossEntropyLoss(weight=weights)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total_steps = max(1, (len(train_loader) // max(1, args.grad_accum)) * args.epochs)
    sched = get_linear_schedule_with_warmup(opt, int(0.1 * total_steps), total_steps)

    best_f1, best_state, best_epoch, bad = -1.0, None, 0, 0
    t0 = time.time()

    for epoch in range(1, args.epochs + 1):
        model.train()
        running_loss = 0.0
        opt.zero_grad()
        for step, batch in enumerate(train_loader, 1):
            out = model(
                input_ids=batch["input_ids"].to(device),
                attention_mask=batch["attention_mask"].to(device),
            )
            loss = loss_fn(out.logits, batch["labels"].to(device)) / args.grad_accum
            loss.backward()
            running_loss += loss.item() * args.grad_accum
            if step % args.grad_accum == 0 or step == len(train_loader):
                nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                sched.step()
                opt.zero_grad()

        yt, yp = predict_loader(model, val_loader, device)
        ev = evaluate(yt, yp)
        tag = ""
        if ev["macro_f1"] > best_f1 + 1e-4:
            best_f1, best_epoch, bad = ev["macro_f1"], epoch, 0
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            tag = "  ← terbaik"
        else:
            bad += 1
        print(f"epoch {epoch:>2}/{args.epochs}  loss {running_loss/len(train_loader):.4f}  "
              f"val_acc {ev['accuracy']:.3f}  val_f1 {ev['macro_f1']:.3f}{tag}")
        if bad >= args.patience:
            print(f"Early stopping (tidak membaik {args.patience} epoch).")
            break

    if best_state is not None:
        model.load_state_dict({k: v.to(device) for k, v in best_state.items()})

    val_ev = evaluate(*predict_loader(model, val_loader, device))
    test_ev = evaluate(*predict_loader(model, test_loader, device))
    print_report(f"VALIDASI (epoch {best_epoch})", val_ev)
    print_report("TEST (domain baru)", test_ev)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out_dir)
    tokenizer.save_pretrained(out_dir)
    meta = {
        "base_model": args.model,
        "dataset": str(args.data),
        "dataset_size": len(rows),
        "split": {"train": len(train), "val": len(val), "test": len(test), "strategy": "group_by_registered_domain"},
        "best_epoch": best_epoch,
        "max_length": args.max_length,
        "train_seconds": round(time.time() - t0, 1),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "validation": val_ev,
        "test": test_ev,
    }
    (out_dir / "evaluation.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nModel BERT tersimpan → {out_dir}")


if __name__ == "__main__":
    main()
