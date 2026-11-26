"""Conventional baselines the SNN is compared against (same features, same benign training data, same threshold rule)."""
import numpy as np


def _L(X):
    return np.log1p(np.maximum(X, 0.0))


class Rate:
    """Total event rate: |z| of log total count. The simplest thing an operator would alert on."""
    name = "rate_zscore"

    def fit(self, X, breaks=(), n_types=None):
        t = np.log1p(X[:, :n_types].sum(1)); self.m, self.s = t.mean(), t.std() + 1e-6; self.n = n_types; return self

    def score(self, X, breaks=()):
        return np.abs((np.log1p(X[:, :self.n].sum(1)) - self.m) / self.s)


class Mahalanobis:
    """Distance from the benign feature distribution (full covariance, shrinkage): the strong classical anomaly baseline."""
    name = "mahalanobis"

    def fit(self, X, breaks=(), n_types=None):
        L = _L(X); self.m, self.s = L.mean(0), L.std(0) + 1e-6
        Z = (L - self.m) / self.s; C = np.cov(Z.T); C = 0.9 * C + 0.1 * np.eye(len(C)); self.P = np.linalg.inv(C); return self

    def score(self, X, breaks=()):
        Z = (_L(X) - self.m) / self.s
        return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", Z, self.P, Z), 0.0))


class EwmaMahalanobis:
    """Temporal baseline without spikes: residual against an exponentially weighted moving average, then Mahalanobis on residuals."""
    name = "ewma_mahalanobis"

    def __init__(self, alpha=0.3):
        self.alpha = alpha

    def _resid(self, X, breaks):
        L, br, out, e = (_L(X) - self.m) / self.s, set(int(i) for i in breaks), [], None
        for i, z in enumerate(L):
            if e is None or i in br:
                e = z
            out.append(z - e); e = self.alpha * z + (1 - self.alpha) * e
        return np.array(out)

    def fit(self, X, breaks=(), n_types=None):
        L = _L(X); self.m, self.s = L.mean(0), L.std(0) + 1e-6
        R = self._resid(X, breaks); C = np.cov(R.T); self.P = np.linalg.inv(0.9 * C + 0.1 * np.eye(len(C))); return self

    def score(self, X, breaks=()):
        R = self._resid(X, breaks)
        return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", R, self.P, R), 0.0))
