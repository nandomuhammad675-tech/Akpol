"""Model AI berbasis URL (fastText-style) — bekerja untuk link APA PUN.

Model ini hanya membaca string URL (n-gram karakter + token + fitur leksikal),
sehingga tetap bisa memberi prediksi walaupun halaman tidak dapat diakses,
diblokir bot, sudah mati, atau berupa file unduhan.

Arsitektur:  EmbeddingBag(hash n-gram) ⊕ fitur numerik → MLP → 3 kelas
Kelas     :  0 legitimate · 1 phishing · 2 online_gambling
"""
from __future__ import annotations

import json
import os
from typing import Optional

import torch
from torch import nn

from urltools import DENSE_NAMES, NUM_BUCKETS, url_dense_features, url_sparse_features

LABELS = ["legitimate", "phishing", "online_gambling"]
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DIR = os.path.join(BASE_DIR, "models", "url_model")


class UrlNet(nn.Module):
    def __init__(self, num_buckets: int = NUM_BUCKETS, emb_dim: int = 32,
                 dense_dim: int = len(DENSE_NAMES), hidden: int = 64,
                 num_labels: int = len(LABELS), dropout: float = 0.2):
        super().__init__()
        self.emb = nn.EmbeddingBag(num_buckets, emb_dim, mode="mean")
        self.dense_norm = nn.LayerNorm(dense_dim)
        self.mlp = nn.Sequential(
            nn.Linear(emb_dim + dense_dim, hidden),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden, num_labels),
        )
        nn.init.normal_(self.emb.weight, std=0.05)

    def forward(self, ids, offsets, dense):
        e = self.emb(ids, offsets)
        return self.mlp(torch.cat([e, self.dense_norm(dense)], dim=1))


def featurize_batch(urls: list[str]):
    ids, offsets, dense = [], [], []
    for u in urls:
        offsets.append(len(ids))
        ids.extend(url_sparse_features(u))
        dense.append(url_dense_features(u))
    return (
        torch.tensor(ids, dtype=torch.long),
        torch.tensor(offsets, dtype=torch.long),
        torch.tensor(dense, dtype=torch.float32),
    )


# ── Inferensi ───────────────────────────────────────────────────────────────

_model: Optional[UrlNet] = None
_meta: dict = {}
_error: Optional[str] = None


def load(model_dir: str = DEFAULT_DIR) -> bool:
    global _model, _meta, _error
    try:
        with open(os.path.join(model_dir, "config.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        m = UrlNet(num_buckets=cfg["num_buckets"], emb_dim=cfg["emb_dim"],
                   dense_dim=cfg["dense_dim"], hidden=cfg["hidden"],
                   num_labels=len(cfg["labels"]))
        state = torch.load(os.path.join(model_dir, "url_model.pt"), map_location="cpu", weights_only=True)
        m.load_state_dict({k: v.float() for k, v in state.items()})
        m.eval()
        _model = m
        _meta = cfg
        eval_path = os.path.join(model_dir, "evaluation.json")
        if os.path.exists(eval_path):
            with open(eval_path, encoding="utf-8") as f:
                ev = json.load(f)
            _meta["test_macro_f1"] = ev.get("test", {}).get("macro_f1")
            _meta["test_accuracy"] = ev.get("test", {}).get("accuracy")
        print(f"[url_model] Model URL dimuat ({model_dir}).")
        return True
    except FileNotFoundError:
        _error = "Model URL belum dilatih. Jalankan training/train_url_model.py"
    except Exception as e:  # pragma: no cover
        _error = str(e)
    print(f"[url_model] Tidak aktif: {_error}")
    return False


def available() -> bool:
    return _model is not None


def status() -> dict:
    return {
        "loaded": _model is not None,
        "error": _error,
        "test_macro_f1": _meta.get("test_macro_f1"),
        "test_accuracy": _meta.get("test_accuracy"),
        "trained_at": _meta.get("trained_at"),
    }


@torch.no_grad()
def predict(url: str) -> Optional[dict]:
    """Probabilitas tiap kelas untuk sebuah URL, atau None bila model tidak ada."""
    if _model is None:
        return None
    ids, offsets, dense = featurize_batch([url])
    probs = torch.softmax(_model(ids, offsets, dense), dim=1)[0].tolist()
    return {lab: round(p, 4) for lab, p in zip(_meta.get("labels", LABELS), probs)}


load()
