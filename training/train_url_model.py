"""Training model AI berbasis URL (bisa memeriksa link apa pun, bahkan yang offline).

Perbaikan vs train_bert lama:
  * Split per-DOMAIN (train/val/test) → tidak ada kebocoran domain.
  * Class weighting untuk data tidak seimbang.
  * Early stopping berdasarkan Macro-F1 validasi + simpan checkpoint terbaik.
  * Metrik lengkap (precision/recall/F1/confusion matrix) disimpan ke evaluation.json.
  * Ringan: CPU cukup, selesai dalam hitungan detik–menit.

Jalankan:
  python training/build_datasets.py
  python training/train_url_model.py [--epochs 40] [--emb-dim 32]
Output: backend/models/url_model/{url_model.pt, config.json, evaluation.json}
"""
from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone

import torch
from torch import nn

from common import (BACKEND_DIR, DATA_DIR, LABEL2ID, LABELS, class_weights,
                    evaluate, group_split, print_report, read_csv)
from url_model import UrlNet, featurize_batch
from urltools import DENSE_NAMES, NUM_BUCKETS


def batches(rows, size, shuffle, rng):
    idx = list(range(len(rows)))
    if shuffle:
        rng.shuffle(idx)
    for i in range(0, len(idx), size):
        chunk = [rows[j] for j in idx[i:i + size]]
        ids, offsets, dense = featurize_batch([r["url"] for r in chunk])
        y = torch.tensor([LABEL2ID[r["label"]] for r in chunk], dtype=torch.long)
        yield ids, offsets, dense, y


@torch.no_grad()
def predict_rows(model, rows, size=512):
    model.eval()
    preds = []
    for i in range(0, len(rows), size):
        ids, offsets, dense = featurize_batch([r["url"] for r in rows[i:i + size]])
        preds.extend(model(ids, offsets, dense).argmax(1).tolist())
    return preds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(DATA_DIR / "url_dataset.csv"))
    ap.add_argument("--out", default=str(BACKEND_DIR / "models" / "url_model"))
    ap.add_argument("--epochs", type=int, default=40)
    ap.add_argument("--batch-size", type=int, default=64)
    ap.add_argument("--lr", type=float, default=3e-3)
    ap.add_argument("--emb-dim", type=int, default=32)
    ap.add_argument("--hidden", type=int, default=64)
    ap.add_argument("--patience", type=int, default=6)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    rng = random.Random(args.seed)

    rows = [r for r in read_csv(__import__("pathlib").Path(args.data)) if r["label"] in LABEL2ID]
    if not rows:
        raise SystemExit("Dataset kosong. Jalankan dulu: python training/build_datasets.py")
    train, val, test = group_split(rows, "label", "group", seed=args.seed)

    print("=" * 60)
    print("SCAMGUARD · TRAINING MODEL URL")
    print("=" * 60)
    for name, part in (("train", train), ("val", val), ("test", test)):
        c = {l: sum(1 for r in part if r["label"] == l) for l in LABELS}
        print(f"{name:<6}{len(part):>6}  {c}")

    model = UrlNet(num_buckets=NUM_BUCKETS, emb_dim=args.emb_dim, hidden=args.hidden)
    weights = torch.tensor(class_weights([LABEL2ID[r["label"]] for r in train], len(LABELS)))
    loss_fn = nn.CrossEntropyLoss(weight=weights, label_smoothing=0.01)
    # Embedding memakai lr lebih besar & tanpa weight decay; MLP dengan weight decay
    opt = torch.optim.AdamW([
        {"params": model.emb.parameters(), "lr": args.lr * 3, "weight_decay": 0.0},
        {"params": list(model.mlp.parameters()) + list(model.dense_norm.parameters()), "weight_decay": 1e-3},
    ], lr=args.lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.epochs)

    best_f1, best_state, best_epoch, bad = -1.0, None, 0, 0
    t0 = time.time()
    for epoch in range(1, args.epochs + 1):
        model.train()
        total, n = 0.0, 0
        for ids, offsets, dense, y in batches(train, args.batch_size, True, rng):
            opt.zero_grad()
            loss = loss_fn(model(ids, offsets, dense), y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            opt.step()
            total += loss.item() * len(y)
            n += len(y)
        sched.step()
        ev = evaluate([LABEL2ID[r["label"]] for r in val], predict_rows(model, val))
        flag = ""
        if ev["macro_f1"] > best_f1 + 1e-4:
            best_f1, best_epoch, bad = ev["macro_f1"], epoch, 0
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            flag = "  ← terbaik"
        else:
            bad += 1
        print(f"epoch {epoch:>2}  loss {total / max(1, n):.4f}  val_acc {ev['accuracy']:.3f}  val_f1 {ev['macro_f1']:.3f}{flag}")
        if bad >= args.patience:
            print(f"Early stopping (tidak membaik {args.patience} epoch).")
            break

    model.load_state_dict(best_state)
    val_ev = evaluate([LABEL2ID[r["label"]] for r in val], predict_rows(model, val))
    test_ev = evaluate([LABEL2ID[r["label"]] for r in test], predict_rows(model, test))
    print_report(f"VALIDASI (epoch terbaik {best_epoch})", val_ev)
    print_report("TEST (domain yang tidak pernah dilihat model)", test_ev)

    # Contoh salah prediksi pada test → bahan perbaikan data
    preds = predict_rows(model, test)
    wrong = [(r["url"], r["label"], LABELS[p]) for r, p in zip(test, preds) if LABELS[p] != r["label"]]
    if wrong:
        print("\nContoh salah prediksi (maks 12):")
        for u, t, p in wrong[:12]:
            print(f"  [{t} → {p}] {u[:90]}")

    from pathlib import Path
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    state = {k: (v.half() if k == "emb.weight" else v) for k, v in model.state_dict().items()}
    torch.save(state, out / "url_model.pt")
    cfg = {
        "labels": LABELS, "num_buckets": NUM_BUCKETS, "emb_dim": args.emb_dim,
        "dense_dim": len(DENSE_NAMES), "hidden": args.hidden, "dense_names": DENSE_NAMES,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (out / "config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    evaluation = {
        "model": "UrlNet (fastText-style char n-gram + lexical features)",
        "dataset": str(args.data), "dataset_size": len(rows),
        "split": {"train": len(train), "val": len(val), "test": len(test), "strategy": "group_by_registered_domain"},
        "best_epoch": best_epoch, "train_seconds": round(time.time() - t0, 1),
        "validation": val_ev, "test": test_ev,
    }
    (out / "evaluation.json").write_text(json.dumps(evaluation, indent=2), encoding="utf-8")
    size_mb = (out / "url_model.pt").stat().st_size / 1e6
    print(f"\nModel tersimpan → {out}  ({size_mb:.1f} MB)")


if __name__ == "__main__":
    main()
