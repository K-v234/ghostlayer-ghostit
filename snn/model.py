"""SNN anomaly model, benign-only formulation: a reservoir turns the temporal feature sequence into spike-count states; the model learns
the distribution of those states on BENIGN history (PCA + whitening) and scores a bucket by its distance from that distribution.
Artefacts are versioned and hashed; a mismatch refuses to load (ModelError). Nothing here writes outside the path it is given."""
import hashlib
import io
import json
import time

import numpy as np

from .lif import Reservoir

VERSION = "snn-1"


class ModelError(Exception):
    pass


def _prep(X, mean, std):
    return (np.log1p(np.maximum(X, 0.0)) - mean) / std


class SNNModel:
    def __init__(self, n_in, n=256, k=16, seed=7, **kw):
        self.n_in, self.n, self.k, self.seed, self.kw = n_in, n, k, seed, kw
        self.res = Reservoir(n_in, n, seed, **kw)

    def _states(self, X, breaks=()):
        """Spike-count states for X; the reservoir is reset at every index in breaks (a gap in time: agent off, restart)."""
        Z, out, br = _prep(X, self.mean, self.std), [], set(int(i) for i in breaks)
        self.res.reset()
        for i, z in enumerate(Z):
            if i in br:
                self.res.reset()
            out.append(self.res.step(z))
        return np.log1p(np.array(out)) if out else np.zeros((0, self.n))

    def fit(self, X, breaks=()):
        """X: (T, n_in) raw non-negative counts from benign time. Returns self."""
        L = np.log1p(np.maximum(X, 0.0))
        self.mean, self.std = L.mean(0), L.std(0) + 1e-6
        S = self._states(X, breaks)
        self.phi_mean = S.mean(0)
        U, sv, Vt = np.linalg.svd(S - self.phi_mean, full_matrices=False)
        self.comp = Vt[: self.k]
        self.var = (sv[: self.k] ** 2) / max(len(S) - 1, 1) + 1e-6
        self.res.reset()
        return self

    def score_step(self, x):
        """Streaming: one raw feature vector -> anomaly score (float). Keeps reservoir state."""
        s = np.log1p(self.res.step(_prep(x[None, :], self.mean, self.std)[0]))
        p = self.comp @ (s - self.phi_mean)
        return float(np.sqrt(np.sum(p * p / self.var)))

    def _distance(self, S):
        P = (S - self.phi_mean) @ self.comp.T
        return np.sqrt(np.sum(P * P / self.var, axis=1))

    def score(self, X, breaks=()):
        return self._distance(self._states(X, breaks))

    def firing_rate(self, X, breaks=()):
        return float(np.mean(np.expm1(self._states(X, breaks)) > 0))

    # ---- artefact -------------------------------------------------------------------------------------
    def save(self, path, meta=None):
        buf = io.BytesIO()
        np.savez_compressed(buf, mean=self.mean, std=self.std, phi_mean=self.phi_mean, comp=self.comp, var=self.var)
        raw = buf.getvalue()
        open(path + ".npz", "wb").write(raw)
        side = {"version": VERSION, "sha256": hashlib.sha256(raw).hexdigest(), "n_in": self.n_in, "n": self.n, "k": self.k, "seed": self.seed,
                "reservoir": self.kw, "saved_at": int(time.time()), "meta": meta or {}}
        json.dump(side, open(path + ".json", "w"), indent=1)
        return side

    @classmethod
    def load(cls, path, n_in):
        try:
            side = json.load(open(path + ".json")); raw = open(path + ".npz", "rb").read()
        except (OSError, ValueError) as e:
            raise ModelError("cannot read model: %s" % e)
        if side.get("version") != VERSION:
            raise ModelError("model version %s, runtime expects %s" % (side.get("version"), VERSION))
        if hashlib.sha256(raw).hexdigest() != side.get("sha256"):
            raise ModelError("model file hash mismatch (altered or corrupt)")
        if side.get("n_in") != n_in:
            raise ModelError("model expects %s input features, runtime provides %s" % (side.get("n_in"), n_in))
        m = cls(side["n_in"], side["n"], side["k"], side["seed"], **side.get("reservoir", {}))
        z = np.load(io.BytesIO(raw))
        m.mean, m.std, m.phi_mean, m.comp, m.var = (z[k] for k in ("mean", "std", "phi_mean", "comp", "var"))
        return m


class ShadowRunner:
    """Wraps a model for a shadow service: NEVER raises, NEVER blocks the caller's path. A bad input or a failed model yields None and a
    counted error; evidence is typed and carries the model version, window and cost."""
    def __init__(self, model, version=VERSION):
        self.model, self.version = model, version
        self.stats = {"scored": 0, "rejected_input": 0, "errors": 0}

    def step(self, x, window_start=None):
        try:
            x = np.asarray(x, dtype=float)
            if x.shape != (self.model.n_in,) or not np.all(np.isfinite(x)) or np.any(x < 0):
                self.stats["rejected_input"] += 1
                return None
            t0 = time.perf_counter()
            sc = self.model.score_step(x)
            if not np.isfinite(sc):
                self.stats["errors"] += 1
                return None
            self.stats["scored"] += 1
            return {"model_version": self.version, "window_start": window_start, "score": sc, "cost_ms": (time.perf_counter() - t0) * 1000}
        except Exception:
            self.stats["errors"] += 1
            return None
