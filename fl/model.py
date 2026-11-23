"""Anomaly model trained federatedly: a small autoencoder over behavioural feature vectors (numpy, no framework).
The anomaly score of a vector is its reconstruction error. Parameters are one flat float64 vector so that updates,
clipping, noise and aggregation are plain vector arithmetic."""
import hashlib

import numpy as np


class Spec:
    def __init__(self, d, h):
        self.d, self.h = d, h
        self.shapes = [("W1", (h, d)), ("b1", (h,)), ("W2", (d, h)), ("b2", (d,))]
        self.size = sum(int(np.prod(s)) for _, s in self.shapes)

    def unpack(self, p):
        out, i = {}, 0
        for name, shape in self.shapes:
            n = int(np.prod(shape))
            out[name] = p[i:i + n].reshape(shape)
            i += n
        return out

    def init(self, seed=0):
        r = np.random.default_rng(seed)
        parts = [r.normal(0, 1 / np.sqrt(self.d), (self.h, self.d)).ravel(), np.zeros(self.h),
                 r.normal(0, 1 / np.sqrt(self.h), (self.d, self.h)).ravel(), np.zeros(self.d)]
        return np.concatenate(parts)


def digest(params):
    return hashlib.sha256(np.asarray(params, dtype="<f8").tobytes()).hexdigest()


def forward(spec, p, X):
    w = spec.unpack(p)
    Z = np.tanh(X @ w["W1"].T + w["b1"])
    return Z, Z @ w["W2"].T + w["b2"]


def loss(spec, p, X):
    return float(np.mean((forward(spec, p, X)[1] - X) ** 2))


def grad(spec, p, X):
    w = spec.unpack(p)
    Z, R = forward(spec, p, X)
    n, d = X.shape
    dR = 2.0 * (R - X) / (n * d)
    gW2 = dR.T @ Z
    gb2 = dR.sum(0)
    dZ = (dR @ w["W2"]) * (1 - Z ** 2)
    gW1 = dZ.T @ X
    gb1 = dZ.sum(0)
    return np.concatenate([gW1.ravel(), gb1, gW2.ravel(), gb2])


def train(spec, p, X, epochs=5, lr=0.05, batch=64, seed=0):
    """Local training. Returns the new parameter vector (the caller computes the update = new - old)."""
    p = p.copy()
    r = np.random.default_rng(seed)
    n = len(X)
    for _ in range(epochs):
        idx = r.permutation(n)
        for i in range(0, n, batch):
            p -= lr * grad(spec, p, X[idx[i:i + batch]])
    return p


def scores(spec, p, X):
    return np.mean((forward(spec, p, X)[1] - X) ** 2, axis=1)


def auroc(benign_scores, malicious_scores):
    """Probability that a malicious sample scores higher than a benign one (rank based, ties count half)."""
    b, m = np.asarray(benign_scores), np.asarray(malicious_scores)
    allv = np.concatenate([b, m])
    ranks = allv.argsort().argsort() + 1.0
    # average ranks for ties
    _, inv, cnt = np.unique(allv, return_inverse=True, return_counts=True)
    sums = np.zeros(len(cnt))
    np.add.at(sums, inv, ranks)
    ranks = (sums / cnt)[inv]
    return float((ranks[len(b):].sum() - len(m) * (len(m) + 1) / 2) / (len(b) * len(m)))
