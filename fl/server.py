"""Federated aggregation server: round lifecycle, update validation, FLTrust, signed model versions. State lives in
PostgreSQL (db/migrations/0007_federated.sql); every decision is recorded in fl_events.
The server holds the model-signing key and the trusted reference key's PUBLIC half only."""
import json
import math
import uuid

import numpy as np

import ghostit_db as G
from . import aggregate, dp, merkle, model, protocol


class Refused(Exception):
    pass


def _norm(X, mean, std):
    return (np.asarray(X, dtype=np.float64) - mean) / std


class Server:
    def __init__(self, spec, reference, reference_sig, reference_pub, model_priv, model_signer="ghost-fl-model-key-1", connect=None, rng=None):
        merkle.verify(reference, reference_sig, reference_pub)            # a tampered reference never gets used
        self.spec, self.ref, self.model_priv, self.signer = spec, reference, model_priv, model_signer
        self.mean, self.std = reference.stats()
        self.ref_root = reference.merkle_root()
        self._connect = connect or G.connect
        self.rng = rng or np.random.default_rng()       # OS entropy: DP noise must not be predictable

    # ---- events ------------------------------------------------------------------------------------
    def _event(self, c, event, round_id=None, client_id=None, detail=None):
        from psycopg.types.json import Jsonb
        c.execute("INSERT INTO fl_events (event, round_id, client_id, detail) VALUES (%s, %s, %s, %s)", (event, round_id, client_id, Jsonb(detail or {})))

    # ---- models ------------------------------------------------------------------------------------
    def _store_model(self, c, version, params, parent_sha, round_id=None):
        stmt = protocol.model_statement(version, params, self.mean, self.std, parent_sha, self.ref.version, self.ref_root)
        sha = model.digest(params)
        c.execute("INSERT INTO fl_models (model_version, params, params_sha256, parent_sha256, norm_mean, norm_std, reference_version, reference_root, "
                  "statement, signature, signer, round_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                  (version, np.asarray(params, "<f8").tobytes(), sha, parent_sha, np.asarray(self.mean, "<f8").tobytes(), np.asarray(self.std, "<f8").tobytes(),
                   self.ref.version, self.ref_root, stmt, protocol.sign(stmt, self.model_priv), self.signer, round_id))
        self._event(c, "model_created", round_id, None, {"version": version, "sha256": sha})

    def init_model(self, seed=0):
        with self._connect() as c:
            if c.execute("SELECT 1 FROM fl_models LIMIT 1").fetchone() is None:
                self._store_model(c, 1, self.spec.init(seed), None)

    def latest_model(self):
        with self._connect() as c:
            r = c.execute("SELECT * FROM fl_models ORDER BY model_version DESC LIMIT 1").fetchone()
        return {"version": r["model_version"], "params": np.frombuffer(bytes(r["params"]), "<f8").copy(), "sha256": r["params_sha256"],
                "norm_mean": np.frombuffer(bytes(r["norm_mean"]), "<f8").copy(), "norm_std": np.frombuffer(bytes(r["norm_std"]), "<f8").copy(),
                "statement": r["statement"], "signature": r["signature"]}

    # ---- participants and rounds -------------------------------------------------------------------
    def register_client(self, client_id, tenant, public_hex):
        with self._connect() as c:
            c.execute("INSERT INTO fl_clients (client_id, tenant_id, public_key) VALUES (%s, %s, %s) ON CONFLICT (client_id) DO UPDATE "
                      "SET public_key = EXCLUDED.public_key, status = 'active'", (client_id, tenant, public_hex))
            self._event(c, "client_registered", None, client_id, {"tenant": tenant})

    def revoke_client(self, client_id):
        with self._connect() as c:
            c.execute("UPDATE fl_clients SET status = 'revoked' WHERE client_id = %s", (client_id,))
            self._event(c, "client_revoked", None, client_id)

    def open_round(self, epochs=3, lr=0.05, batch=64, clip_norm=1.0, epsilon=math.inf, delta=1e-5, min_clients=3,
                   privacy="central", rho=0.5, kappa=0.5, eps_floor=0.1, eps_cap=8.0, total_budget=32.0):
        """epsilon is the optional LOCAL noise each client adds (default none). privacy='central' adds calibrated noise once to
        the aggregate, with epsilon chosen from the cohort size (dp.plan_central); privacy='none' is for tests and benchmarks."""
        from psycopg.types.json import Jsonb
        m = self.latest_model()
        spec = {"epochs": epochs, "lr": lr, "batch": batch, "clip_norm": repr(float(clip_norm)), "epsilon": repr(float(epsilon)),
                "delta": repr(float(delta)), "min_clients": min_clients,
                "privacy": {"mode": privacy, "rho": rho, "kappa": kappa, "eps_floor": eps_floor, "eps_cap": eps_cap, "total_budget": total_budget}}
        with self._connect() as c:
            if c.execute("SELECT 1 FROM fl_rounds WHERE state = 'open'").fetchone():
                raise Refused("a round is already open")
            rid = c.execute("INSERT INTO fl_rounds (base_version, base_sha256, spec) VALUES (%s, %s, %s) RETURNING round_id",
                            (m["version"], m["sha256"], Jsonb(spec))).fetchone()["round_id"]
            self._event(c, "round_opened", rid, None, spec)
        return rid

    def round_spec(self, round_id):
        with self._connect() as c:
            r = c.execute("SELECT * FROM fl_rounds WHERE round_id = %s", (round_id,)).fetchone()
        return r

    # ---- updates -----------------------------------------------------------------------------------
    def _refuse(self, c, rid, client, why):
        self._event(c, "update_refused", rid, client, {"reason": why})
        c.commit()
        raise Refused(why)

    def submit(self, text, signature_hex):
        """'accepted' or raises Refused with the reason (also recorded)."""
        try:
            env = protocol.parse_update(text)
        except protocol.ProtocolError as e:
            with self._connect() as c:
                self._refuse(c, None, None, "malformed: %s" % e)
        rid, client = env["round_id"], env["client_id"]
        with self._connect() as c:
            cl = c.execute("SELECT public_key, status FROM fl_clients WHERE client_id = %s", (client,)).fetchone()
            if cl is None or cl["status"] != "active":
                self._refuse(c, rid, client, "unknown or revoked client")
            if not protocol.verify_sig(text, signature_hex, cl["public_key"]):
                self._refuse(c, rid, client, "bad signature")
            rd = c.execute("SELECT state, base_sha256, spec FROM fl_rounds WHERE round_id = %s", (rid,)).fetchone()
            if rd is None or rd["state"] != "open":
                self._refuse(c, rid, client, "round is not open")
            sp = rd["spec"]
            if env["base_sha256"] != rd["base_sha256"]:
                self._refuse(c, rid, client, "update is based on a different model")
            if (env["clip_norm"], env["epsilon"], env["delta"]) != (sp["clip_norm"], sp["epsilon"], sp["delta"]):
                self._refuse(c, rid, client, "privacy parameters differ from the round's")
            if not (1 <= env["n_samples"] <= 10_000_000):
                self._refuse(c, rid, client, "implausible sample count")
            try:
                u = protocol.decode_update(env["update"], self.spec.size)
            except Exception as e:
                self._refuse(c, rid, client, "undecodable update: %s" % e)
            if not np.all(np.isfinite(u)):
                self._refuse(c, rid, client, "non-finite values")
            clip, eps, delta = float(sp["clip_norm"]), float(sp["epsilon"]), float(sp["delta"])
            bound = clip if math.isinf(eps) else clip + 8 * dp.sigma(clip, eps, delta) * math.sqrt(self.spec.size)
            if float(np.linalg.norm(u)) > bound * 1.05 + 1e-6:
                self._refuse(c, rid, client, "update norm %.3g exceeds what clipping and noise allow" % np.linalg.norm(u))
            if c.execute("INSERT INTO fl_updates (round_id, client_id, envelope, signature, n_samples) VALUES (%s,%s,%s,%s,%s) "
                         "ON CONFLICT DO NOTHING RETURNING 1", (rid, client, text, signature_hex, env["n_samples"])).fetchone() is None:
                self._refuse(c, rid, client, "duplicate update for this round")
            self._event(c, "update_accepted", rid, client, {"n_samples": env["n_samples"]})
        return "accepted"

    # ---- aggregation -------------------------------------------------------------------------------
    def close_round(self, round_id, max_regression=1.5):
        """Aggregate with FLTrust and publish a new signed model version, or fail the round (and keep the old model)."""
        from psycopg.types.json import Jsonb
        with self._connect() as c:
            rd = c.execute("UPDATE fl_rounds SET state = 'closed', closed_at = now() WHERE round_id = %s AND state = 'open' RETURNING base_version, spec",
                           (round_id,)).fetchone()
            if rd is None:
                raise Refused("round is not open")
            sp = rd["spec"]
            ups = c.execute("SELECT client_id, envelope FROM fl_updates WHERE round_id = %s ORDER BY client_id", (round_id,)).fetchall()
            base = c.execute("SELECT params FROM fl_models WHERE model_version = %s", (rd["base_version"],)).fetchone()
            base = np.frombuffer(bytes(base["params"]), "<f8").copy()

            def fail(why):
                c.execute("UPDATE fl_rounds SET state = 'failed', reason = %s WHERE round_id = %s", (why, round_id))
                self._event(c, "round_failed", round_id, None, {"reason": why})
                return {"state": "failed", "reason": why}

            if len(ups) < sp["min_clients"]:
                return fail("only %d update(s), %d required" % (len(ups), sp["min_clients"]))
            Xr = _norm(self.ref.benign(), self.mean, self.std)
            ref_p = model.train(self.spec, base, Xr, epochs=sp["epochs"], lr=sp["lr"], batch=sp["batch"], seed=round_id)
            ref_delta = ref_p - base
            deltas = [protocol.decode_update(json.loads(u["envelope"])["update"], self.spec.size) for u in ups]
            pv, noise, priv_row = sp.get("privacy", {"mode": "none"}), None, None
            try:
                if pv["mode"] == "central":
                    delta = float(sp["delta"])
                    eps = dp.plan_central(len(ups), self.spec.size, delta, pv["rho"], pv["kappa"], pv["eps_floor"], pv["eps_cap"])
                    if eps is None:
                        need = dp.min_cohort(self.spec.size, delta, pv["eps_cap"], pv["rho"], pv["kappa"])
                        return fail("cohort of %d is too small for epsilon <= %g: at least %d participants are needed (no federation this round)"
                                    % (len(ups), pv["eps_cap"], need))
                    spent = c.execute("SELECT coalesce(max(cumulative_epsilon), 0) AS e FROM fl_privacy").fetchone()["e"]
                    if spent + eps > pv["total_budget"] + 1e-9:
                        return fail("privacy budget of the model is spent (%.2f of %.2f epsilon)" % (spent, pv["total_budget"]))
                    agg, scores, sens = aggregate.fltrust_bounded(deltas, ref_delta, pv["rho"])
                    sig = dp.sigma(sens, eps, delta)
                    noise = self.rng.normal(0.0, sig, size=agg.shape)
                    agg = agg + noise
                    priv_row = ("central", eps, delta, len(ups), sens, sig, spent + eps)
                else:
                    agg, scores = aggregate.fltrust(deltas, ref_delta)
            except aggregate.AllClientsRejected as e:
                return fail(str(e))
            new = base + agg
            before, after = model.loss(self.spec, base, Xr), model.loss(self.spec, new, Xr)
            for u, s in zip(ups, scores):
                c.execute("UPDATE fl_updates SET trust = %s WHERE round_id = %s AND client_id = %s", (s, round_id, u["client_id"]))
            if not np.isfinite(after) or after > before * max_regression:
                return fail("new model regressed on the reference benign data (%.4g -> %.4g): kept the previous model" % (before, after))
            ver = c.execute("SELECT max(model_version) AS v FROM fl_models").fetchone()["v"] + 1
            self._store_model(c, ver, new, model.digest(base), round_id)
            if priv_row:
                c.execute("INSERT INTO fl_privacy (round_id, mode, epsilon, delta, cohort, sensitivity, noise_sigma, cumulative_epsilon) "
                          "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", (round_id, *priv_row))
            res = {"privacy": ({"mode": "central", "epsilon": round(priv_row[1], 4), "cohort": priv_row[3], "cumulative_epsilon": round(priv_row[6], 4)}
                               if priv_row else {"mode": "none"}), "new_version": ver, "trust": dict(zip([u["client_id"] for u in ups], [round(s, 4) for s in scores])),
                   "reference_loss_before": before, "reference_loss_after": after}
            c.execute("UPDATE fl_rounds SET result = %s WHERE round_id = %s", (Jsonb(res), round_id))
            self._event(c, "round_closed", round_id, None, res)
        return {"state": "closed", **res}
