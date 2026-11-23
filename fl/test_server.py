"""Federated server against real PostgreSQL: signed models, signed updates, every refusal, FLTrust rounds with
attackers, failed rounds, the regression guard. Run (repo root):
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest fl.test_server -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import copy
import math
import os
import sys
import unittest
from unittest import mock

import numpy as np
import psycopg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import ghostit_db as G                               # noqa: E402
from fl import aggregate, dp, merkle, model, protocol, synth   # noqa: E402
from fl.client import Client, ClientError            # noqa: E402
from fl.server import Refused, Server                # noqa: E402

D, H = 16, 4
SPEC = model.Spec(D, H)
A = synth.world(D, 3, 0)
REF_PRIV, REF_PUB = merkle.generate_keypair()
MODEL_PRIV, MODEL_PUB = merkle.generate_keypair()


def make_ref(shift=0.6):
    r = np.random.default_rng(1)
    Ar = A + shift * np.random.default_rng(2).normal(size=A.shape)
    X = np.vstack([synth.benign(Ar, 200, r), synth.malicious(A, 40, r)])
    return merkle.ReferenceDataset(X, [0] * 200 + [1] * 40, ["redteam"] * 80 + ["synthetic"] * 80 + ["darpa_tc"] * 80, "2026Q4")


def setUpModule():
    os.environ["GHOST_PG_DSN"] = DSN


def tearDownModule():
    if G._pool is not None:
        G._pool.close()


def q(sql, *a):
    with G.connect() as c:
        return c.execute(sql, a).fetchall()


class Base(unittest.TestCase):
    EPS = math.inf

    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        self.ref = make_ref()
        self.srv = Server(SPEC, self.ref, self.ref.sign(REF_PRIV), REF_PUB, MODEL_PRIV)
        self.srv.init_model()
        self.rng = np.random.default_rng(7)
        self.keys, self.pubs, self.clients, self.data = {}, {}, {}, {}
        for i in range(8):
            self.add_client("c%d" % i)

    def add_client(self, name):
        priv, pub = merkle.generate_keypair()
        self.keys[name] = priv
        self.pubs[name] = pub
        self.srv.register_client(name, "tenant-" + name, pub)
        self.clients[name] = Client(name, priv, SPEC, MODEL_PUB, dp.Budget(100.0), np.random.default_rng(abs(hash(name)) % 1000))
        self.data[name] = synth.benign(A, 200, self.rng)

    def package(self):
        m = self.srv.latest_model()
        return {"statement": m["statement"], "signature": m["signature"], "params": m["params"], "norm_mean": m["norm_mean"], "norm_std": m["norm_std"]}

    def open(self, **kw):
        kw.setdefault("epsilon", self.EPS); kw.setdefault("min_clients", 3); kw.setdefault("lr", 0.1); kw.setdefault("privacy", "none")
        rid = self.srv.open_round(**kw)
        sp = dict(self.srv.round_spec(rid)["spec"], base_sha256=self.srv.round_spec(rid)["base_sha256"])
        return rid, sp

    def honest(self, name, rid, sp):
        return self.clients[name].participate(self.data[name], rid, sp, self.package())

    def forged(self, name, rid, sp, vec, **over):
        t, s = protocol.build_update(rid, name, over.get("base", sp["base_sha256"]), 100, vec, over.get("clip", float(sp["clip_norm"])),
                                     float(over.get("eps", sp["epsilon"])), float(sp["delta"]), "n-" + name, self.keys[name])
        return t, s

    def auroc(self, params):
        m = self.srv.latest_model()
        r = np.random.default_rng(11)
        tb, tm = synth.benign(A, 300, r), synth.malicious(A, 300, r)
        n = lambda X: (X - m["norm_mean"]) / m["norm_std"]
        return model.auroc(model.scores(SPEC, params, n(tb)), model.scores(SPEC, params, n(tm)))


class Rounds(Base):
    def test_a_round_produces_a_better_signed_model(self):
        before = self.srv.latest_model()
        rid, sp = self.open()
        for n in self.clients:
            self.assertEqual(self.srv.submit(*self.honest(n, rid, sp)), "accepted")
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "closed")
        after = self.srv.latest_model()
        self.assertEqual((before["version"], after["version"]), (1, 2))
        self.assertTrue(protocol.verify_model({**self.package()}, MODEL_PUB))
        self.assertGreater(self.auroc(after["params"]), self.auroc(before["params"]) + 0.05)
        self.assertTrue(all(v > 0 for v in res["trust"].values()))
        self.assertIn("round_closed", [r["event"] for r in q("SELECT event FROM fl_events")])
        self.assertEqual(q("SELECT parent_sha256 FROM fl_models WHERE model_version = 2")[0]["parent_sha256"], before["sha256"])

    def test_attackers_cannot_steer_the_model(self):
        m0 = self.srv.latest_model()
        rid, sp = self.open()
        for n in ("c0", "c1", "c2", "c3"):
            self.srv.submit(*self.honest(n, rid, sp))
        honest_u = protocol.decode_update(protocol.parse_update(self.honest("c4", rid, sp)[0])["update"], SPEC.size)
        # sign-flipped, random direction, and zero updates: all well-formed, all within the clipping bound
        self.srv.submit(*self.forged("c4", rid, sp, -dp.clip(honest_u, 1.0)))
        self.srv.submit(*self.forged("c5", rid, sp, dp.clip(np.random.default_rng(3).normal(size=SPEC.size), 1.0)))
        self.srv.submit(*self.forged("c6", rid, sp, np.zeros(SPEC.size)))
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "closed")
        self.assertEqual(res["trust"]["c4"], 0.0); self.assertEqual(res["trust"]["c6"], 0.0)
        self.assertGreater(res["trust"]["c0"], 0.0)
        self.assertGreater(self.auroc(self.srv.latest_model()["params"]), self.auroc(m0["params"]) + 0.03)

    def test_too_few_updates_fails_the_round_and_keeps_the_model(self):
        rid, sp = self.open(min_clients=5)
        for n in ("c0", "c1"):
            self.srv.submit(*self.honest(n, rid, sp))
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(self.srv.latest_model()["version"], 1)

    def test_only_attackers_means_no_model_update(self):
        rid, sp = self.open()
        m = self.srv.latest_model()
        Xr = (self.ref.benign().astype(np.float64) - m["norm_mean"]) / m["norm_std"]
        ref_delta = model.train(SPEC, m["params"], Xr, epochs=sp["epochs"], lr=sp["lr"], batch=sp["batch"], seed=rid) - m["params"]
        for i, n in enumerate(("c0", "c1", "c2")):                  # each is exactly opposed to the server's own reference update
            self.srv.submit(*self.forged(n, rid, sp, dp.clip(-ref_delta * (1 + i), 1.0)))
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "failed")
        self.assertIn("refusing", res["reason"])
        self.assertEqual(self.srv.latest_model()["version"], 1)

    def test_regression_guard_keeps_the_old_model(self):
        rid, sp = self.open()
        for n in self.clients:
            self.srv.submit(*self.honest(n, rid, sp))
        bad = np.random.default_rng(1).normal(size=SPEC.size) * 5
        with mock.patch.object(aggregate, "fltrust", return_value=(bad, [1.0] * 8)):
            res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "failed")
        self.assertIn("regressed", res["reason"])
        self.assertEqual(self.srv.latest_model()["version"], 1)

    def test_one_round_at_a_time_and_a_closed_round_stays_closed(self):
        rid, sp = self.open()
        with self.assertRaises(Refused):
            self.srv.open_round()
        self.srv.close_round(rid)
        with self.assertRaises(Refused):
            self.srv.close_round(rid)


class Refusals(Base):
    def setUp(self):
        super().setUp()
        self.rid, self.sp = self.open()
        self.good_t, self.good_s = self.honest("c0", self.rid, self.sp)

    def refused(self, text, sig, fragment):
        with self.assertRaises(Refused) as cm:
            self.srv.submit(text, sig)
        self.assertIn(fragment, str(cm.exception))
        self.assertIn(fragment, q("SELECT detail->>'reason' AS r FROM fl_events WHERE event = 'update_refused' ORDER BY event_id DESC LIMIT 1")[0]["r"])

    def test_every_kind_of_bad_update_is_refused_and_recorded(self):
        self.refused("not json", "00", "malformed")
        self.refused('{"v":1}', "00", "malformed")
        self.refused(self.good_t, "00" * 64, "bad signature")
        t = self.good_t.replace('"c0"', '"c1"')                     # tampered identity: signature no longer matches
        self.refused(t, self.good_s, "bad signature")
        other_priv, _ = merkle.generate_keypair()
        t2, s2 = protocol.build_update(self.rid, "ghost", self.sp["base_sha256"], 10, np.zeros(SPEC.size), 1.0, math.inf, 1e-5, "n", other_priv)
        self.refused(t2, s2, "unknown or revoked")
        self.refused(*self.forged("c1", self.rid, self.sp, np.zeros(SPEC.size), base="0" * 64), "different model")
        self.refused(*self.forged("c1", self.rid, self.sp, np.zeros(SPEC.size), eps=5.0), "privacy parameters")
        self.refused(*self.forged("c1", self.rid, self.sp, np.zeros(SPEC.size), clip=100.0), "privacy parameters")
        self.refused(*self.forged("c1", self.rid, self.sp, np.full(SPEC.size, np.nan)), "non-finite")
        self.refused(*self.forged("c1", self.rid, self.sp, np.ones(SPEC.size) * 1e6), "exceeds")
        self.refused(*self.forged("c1", self.rid, self.sp, np.zeros(SPEC.size - 1)), "expected")
        t3, s3 = self.forged("c1", 999, self.sp, np.zeros(SPEC.size))
        self.refused(t3, s3, "not open")

    def test_duplicate_and_revoked_clients(self):
        self.assertEqual(self.srv.submit(self.good_t, self.good_s), "accepted")
        self.refused(self.good_t, self.good_s, "duplicate")
        self.srv.revoke_client("c2")
        self.refused(*self.forged("c2", self.rid, self.sp, np.zeros(SPEC.size)), "unknown or revoked")
        self.assertEqual(len(q("SELECT 1 FROM fl_updates")), 1)

    def test_closed_round_accepts_nothing(self):
        self.srv.submit(self.good_t, self.good_s)
        self.srv.close_round(self.rid)
        self.refused(*self.forged("c3", self.rid, self.sp, np.zeros(SPEC.size)), "not open")


class Trust(Base):
    def test_a_tampered_reference_dataset_is_never_used(self):
        ref = make_ref()
        sig = ref.sign(REF_PRIV)
        ref.X[5, 3] += 0.5
        with self.assertRaises(merkle.DatasetError):
            Server(SPEC, ref, sig, REF_PUB, MODEL_PRIV)

    def test_clients_refuse_unsigned_or_altered_models_and_base_mismatch(self):
        rid, sp = self.open()
        pkg = self.package()
        c = self.clients["c0"]
        bad = dict(pkg, params=pkg["params"] + 1e-3)
        with self.assertRaises(ClientError):
            c.participate(self.data["c0"], rid, sp, bad)
        wrong_key = Client("c0", self.keys["c0"], SPEC, REF_PUB, dp.Budget(10), np.random.default_rng(0))
        with self.assertRaises(ClientError):
            wrong_key.participate(self.data["c0"], rid, sp, pkg)
        with self.assertRaises(ClientError):
            c.participate(self.data["c0"], rid, dict(sp, base_sha256="0" * 64), pkg)

    def test_client_stops_when_its_privacy_budget_is_spent(self):
        rid, sp = self.open(epsilon=0.1)
        c = Client("c0", self.keys["c0"], SPEC, MODEL_PUB, dp.Budget(0.15), np.random.default_rng(0))
        c.participate(self.data["c0"], rid, sp, self.package())
        with self.assertRaises(dp.BudgetExhausted):
            c.participate(self.data["c0"], rid, sp, self.package())


class CentralPrivacy(Base):
    def test_a_cohort_too_small_for_useful_privacy_does_not_run_federation(self):
        rid, sp = self.open(privacy="central")                      # 8 clients: needs far more than 8 for epsilon <= 8
        for n in self.clients:
            self.srv.submit(*self.honest(n, rid, sp))
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "failed")
        self.assertIn("too small", res["reason"])
        self.assertEqual(self.srv.latest_model()["version"], 1)
        self.assertEqual(q("SELECT count(*) AS n FROM fl_privacy")[0]["n"], 0)

    def test_central_round_adds_noise_records_the_cost_and_still_learns(self):
        before = self.srv.latest_model()
        rid, sp = self.open(privacy="central", eps_cap=100.0)
        for n in self.clients:
            self.srv.submit(*self.honest(n, rid, sp))
        res = self.srv.close_round(rid)
        self.assertEqual(res["state"], "closed")
        led = q("SELECT * FROM fl_privacy")[0]
        want = dp.plan_central(8, SPEC.size, 1e-5, 0.5, 0.5, 0.1, 100.0)
        self.assertAlmostEqual(led["epsilon"], want, places=6)
        self.assertAlmostEqual(led["noise_sigma"], dp.sigma(led["sensitivity"], led["epsilon"], 1e-5), places=9)
        self.assertEqual((led["cohort"], led["mode"]), (8, "central"))
        self.assertAlmostEqual(led["cumulative_epsilon"], want, places=6)
        self.assertGreater(self.auroc(self.srv.latest_model()["params"]), self.auroc(before["params"]))

    def _release(self, seed):
        """Fresh database, identical clients and identical updates; only the server's noise source differs."""
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        srv = Server(SPEC, self.ref, self.ref.sign(REF_PRIV), REF_PUB, MODEL_PRIV, rng=np.random.default_rng(seed))
        srv.init_model()
        for n in self.clients:
            srv.register_client(n, "t", self.pubs[n])
        rid = srv.open_round(privacy="central", eps_cap=100.0, min_clients=1, lr=0.1)
        sp = dict(srv.round_spec(rid)["spec"], base_sha256=srv.round_spec(rid)["base_sha256"])
        for i, n in enumerate(self.clients):
            u = dp.clip(np.random.default_rng(100 + i).normal(size=SPEC.size), 1.0)
            srv.submit(*protocol.build_update(rid, n, sp["base_sha256"], 50, u, 1.0, math.inf, 1e-5, "n", self.keys[n]))
        self.assertEqual(srv.close_round(rid)["state"], "closed")
        return srv.latest_model()["params"]

    def test_noise_comes_from_the_servers_random_source(self):
        a, b, c = self._release(1), self._release(1), self._release(2)
        self.assertTrue(np.array_equal(a, b))                      # same noise source, same model: the only randomness is the noise
        self.assertFalse(np.allclose(a, c))                        # a different source gives a different model

    def test_total_privacy_budget_stops_further_rounds(self):
        for i in range(2):
            rid, sp = self.open(privacy="central", eps_cap=100.0, total_budget=40.0)
            for n in self.clients:
                self.srv.submit(*self.honest(n, rid, sp))
            res = self.srv.close_round(rid)
            if i == 0:
                self.assertEqual(res["state"], "closed")
        self.assertEqual(res["state"], "failed")
        self.assertIn("budget", res["reason"])
        self.assertEqual(len(q("SELECT 1 FROM fl_privacy")), 1)


class Privacy(Base):
    def test_noise_is_really_added_at_the_rounds_epsilon(self):
        rid, sp = self.open(epsilon=1.0)
        t, _ = self.honest("c0", rid, sp)
        u = protocol.decode_update(protocol.parse_update(t)["update"], SPEC.size)
        s = dp.sigma(1.0, 1.0, 1e-5)
        self.assertGreater(float(np.linalg.norm(u)), 0.5 * s * math.sqrt(SPEC.size))      # dominated by noise, not by the clipped signal


if __name__ == "__main__":
    unittest.main()
