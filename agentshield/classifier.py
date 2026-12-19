"""A tiny prompt-injection classifier in pure numpy.

Features: hashed character 3-5 grams + word 1-2 grams (2**18 buckets, signed hashing),
TF with sublinear scaling and L2 normalisation. Model: L2-regularised logistic
regression trained with Adam on a sparse matrix built by hand (no scikit-learn needed).
"""
from __future__ import annotations

import re
import zlib
from pathlib import Path

import numpy as np

N_FEATURES = 2 ** 18


def _h(s: str) -> int:
    return zlib.crc32(s.encode("utf-8"))


def featurize(text: str) -> dict[int, float]:
    t = re.sub(r"\s+", " ", text.casefold()).strip()
    feats: dict[int, float] = {}
    padded = f" {t} "
    for n in (3, 4, 5):
        for i in range(len(padded) - n + 1):
            g = padded[i : i + n]
            h = _h("c" + g)
            idx, sign = h % N_FEATURES, (1.0 if (h >> 31) & 1 else -1.0)
            feats[idx] = feats.get(idx, 0.0) + sign
    words = re.findall(r"[a-z0-9_']+", t)
    for i, w in enumerate(words):
        for g in (w, " ".join(words[i : i + 2]) if i + 1 < len(words) else None):
            if g is None:
                continue
            h = _h("w" + g)
            idx, sign = h % N_FEATURES, (1.0 if (h >> 31) & 1 else -1.0)
            feats[idx] = feats.get(idx, 0.0) + 2.0 * sign
    # sublinear tf + l2 norm
    for k, v in feats.items():
        feats[k] = np.sign(v) * (1.0 + np.log(abs(v))) if v else 0.0
    norm = np.sqrt(sum(v * v for v in feats.values())) or 1.0
    return {k: v / norm for k, v in feats.items()}


class Sparse:
    """Minimal CSR matrix: enough for X @ w and X.T @ g."""

    def __init__(self, rows: list[dict[int, float]]) -> None:
        indptr = [0]
        idx, val = [], []
        for r in rows:
            idx.extend(r.keys())
            val.extend(r.values())
            indptr.append(len(idx))
        self.indptr = np.array(indptr, dtype=np.int64)
        self.indices = np.array(idx, dtype=np.int64)
        self.data = np.array(val, dtype=np.float32)
        self.n = len(rows)
        self.row_of = np.repeat(np.arange(self.n), np.diff(self.indptr))

    def dot(self, w: np.ndarray) -> np.ndarray:
        prod = self.data * w[self.indices]
        return np.bincount(self.row_of, weights=prod, minlength=self.n)

    def tdot(self, g: np.ndarray) -> np.ndarray:
        return np.bincount(self.indices, weights=self.data * g[self.row_of], minlength=N_FEATURES)


class NGramClassifier:
    def __init__(self, w: np.ndarray | None = None, b: float = 0.0, threshold: float = 0.5) -> None:
        self.w = w if w is not None else np.zeros(N_FEATURES, dtype=np.float32)
        self.b = b
        self.threshold = threshold

    def fit(self, texts: list[str], labels: list[int], epochs: int = 250, lr: float = 0.05, l2: float = 1e-4) -> "NGramClassifier":
        X = Sparse([featurize(t) for t in texts])
        y = np.array(labels, dtype=np.float64)
        w = np.zeros(N_FEATURES)
        b = 0.0
        m, v = np.zeros_like(w), np.zeros_like(w)
        mb = vb = 0.0
        pos_w = (len(y) - y.sum()) / max(y.sum(), 1)  # balance classes
        sw = np.where(y == 1, pos_w, 1.0)
        sw = sw / sw.mean()
        for t in range(1, epochs + 1):
            z = X.dot(w) + b
            p = 1 / (1 + np.exp(-z))
            g = (p - y) * sw / len(y)
            gw = X.tdot(g) + l2 * w
            gb = g.sum()
            m = 0.9 * m + 0.1 * gw
            v = 0.999 * v + 0.001 * gw * gw
            mb = 0.9 * mb + 0.1 * gb
            vb = 0.999 * vb + 0.001 * gb * gb
            w -= lr * (m / (1 - 0.9 ** t)) / (np.sqrt(v / (1 - 0.999 ** t)) + 1e-8)
            b -= lr * (mb / (1 - 0.9 ** t)) / (np.sqrt(vb / (1 - 0.999 ** t)) + 1e-8)
        self.w, self.b = w.astype(np.float32), float(b)
        return self

    def predict_proba(self, texts: list[str]) -> list[float]:
        out = []
        for t in texts:
            f = featurize(t)
            if not f:
                out.append(0.0)
                continue
            idx = np.fromiter(f.keys(), dtype=np.int64)
            val = np.fromiter(f.values(), dtype=np.float32)
            z = float(val @ self.w[idx]) + self.b
            out.append(1 / (1 + np.exp(-z)))
        return out

    def save(self, path: str | Path) -> None:
        nz = np.nonzero(self.w)[0]
        np.savez_compressed(path, idx=nz.astype(np.int32), val=self.w[nz].astype(np.float16), b=self.b, threshold=self.threshold)

    @classmethod
    def load(cls, path: str | Path) -> "NGramClassifier":
        d = np.load(path)
        w = np.zeros(N_FEATURES, dtype=np.float32)
        w[d["idx"]] = d["val"].astype(np.float32)
        return cls(w, float(d["b"]), float(d["threshold"]))
