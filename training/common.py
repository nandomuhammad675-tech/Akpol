"""Helper bersama untuk skrip training (tanpa pandas/sklearn).

- Menambahkan folder backend ke sys.path agar fitur training == fitur produksi.
- Fungsi baca/tulis CSV, split per-domain (mencegah kebocoran data), dan metrik.
"""
from __future__ import annotations

import csv
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
DATA_DIR = Path(__file__).resolve().parent / "data"
SOURCE_DIR = DATA_DIR / "source"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))

LABELS = ["legitimate", "phishing", "online_gambling"]
LABEL2ID = {l: i for i, l in enumerate(LABELS)}


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        print(f"  [lewati] {path} tidak ditemukan")
        return []
    with open(path, encoding="utf-8-sig", newline="", errors="replace") as f:
        return list(csv.DictReader(f))


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def group_split(rows: list[dict], label_key: str, group_key: str,
                ratios=(0.8, 0.1, 0.1), seed: int = 42):
    """Split train/val/test berdasarkan GRUP (domain), terstratifikasi per label.

    Satu domain tidak akan muncul di train dan test sekaligus, sehingga
    skor evaluasi mencerminkan kemampuan generalisasi ke domain baru.
    """
    rng = random.Random(seed)
    by_label: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        by_label[r[label_key]][r[group_key]].append(r)
    train, val, test = [], [], []
    for label, groups in sorted(by_label.items()):
        keys = sorted(groups)
        rng.shuffle(keys)
        n = len(keys)
        n_test = max(1, round(n * ratios[2])) if n >= 3 else 0
        n_val = max(1, round(n * ratios[1])) if n >= 3 else 0
        for i, k in enumerate(keys):
            dest = test if i < n_test else val if i < n_test + n_val else train
            dest.extend(groups[k])
    rng.shuffle(train)
    return train, val, test


def class_weights(labels: list[int], num_labels: int) -> list[float]:
    c = Counter(labels)
    total = len(labels)
    return [total / (num_labels * max(1, c.get(i, 0))) for i in range(num_labels)]


def evaluate(y_true: list[int], y_pred: list[int], labels: list[str] = LABELS) -> dict:
    k = len(labels)
    cm = [[0] * k for _ in range(k)]
    for t, p in zip(y_true, y_pred):
        cm[t][p] += 1
    per = {}
    f1s = []
    for i, name in enumerate(labels):
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(k)) - tp
        fn = sum(cm[i]) - tp
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        per[name] = {"precision": round(prec, 4), "recall": round(rec, 4),
                     "f1": round(f1, 4), "support": sum(cm[i])}
        if sum(cm[i]):
            f1s.append(f1)
    acc = sum(cm[i][i] for i in range(k)) / max(1, len(y_true))
    return {
        "accuracy": round(acc, 4),
        "macro_f1": round(sum(f1s) / max(1, len(f1s)), 4),
        "per_class": per,
        "confusion_matrix": cm,
        "labels": labels,
    }


def print_report(title: str, ev: dict) -> None:
    print(f"\n── {title} ─────────────────────────────")
    print(f"Accuracy : {ev['accuracy']:.4f}   Macro-F1 : {ev['macro_f1']:.4f}")
    print(f"{'kelas':<17}{'prec':>7}{'recall':>8}{'f1':>7}{'n':>6}")
    for name, m in ev["per_class"].items():
        print(f"{name:<17}{m['precision']:>7.3f}{m['recall']:>8.3f}{m['f1']:>7.3f}{m['support']:>6}")
    print("Confusion matrix (baris = label asli, kolom = prediksi):")
    for name, row in zip(ev["labels"], ev["confusion_matrix"]):
        print(f"  {name:<17}{row}")
