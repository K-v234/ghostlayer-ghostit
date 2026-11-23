"""Federated client (runs on the customer's premises; raw data never leaves). It trains locally from a signed model,
privatises the update (clip + Gaussian noise) within its privacy budget, and signs it."""
import uuid

import numpy as np

from . import dp, model, protocol


class ClientError(Exception):
    pass


class Client:
    def __init__(self, client_id, private_hex, spec, trusted_model_pub, budget=None, rng=None):
        self.id, self._priv, self.spec, self.model_pub = client_id, private_hex, spec, trusted_model_pub
        self.budget = budget or dp.Budget(1.0)
        self.rng = rng or np.random.default_rng()

    def participate(self, X_local, round_id, round_spec, pkg):
        """pkg = the server's signed model package. Returns (envelope_text, signature_hex)."""
        if not protocol.verify_model(pkg, self.model_pub):
            raise ClientError("model package is not signed by the trusted model key: refusing to train from it")
        if model.digest(pkg["params"]) != round_spec["base_sha256"]:
            raise ClientError("round is based on a different model than the one provided")
        eps, delta, clip = float(round_spec["epsilon"]), float(round_spec["delta"]), float(round_spec["clip_norm"])
        self.budget.charge(eps, delta)                           # fail before spending any work if the budget is gone
        mean, std = np.asarray(pkg["norm_mean"]), np.asarray(pkg["norm_std"])
        X = (np.asarray(X_local, dtype=np.float64) - mean) / std
        base = np.asarray(pkg["params"], dtype=np.float64)
        new = model.train(self.spec, base, X, epochs=round_spec["epochs"], lr=round_spec["lr"], batch=round_spec["batch"],
                          seed=int(self.rng.integers(1 << 31)))
        upd = dp.privatize(new - base, clip, eps, delta, self.rng)
        return protocol.build_update(round_id, self.id, round_spec["base_sha256"], len(X), upd, clip, eps, delta, uuid.uuid4().hex, self._priv)
