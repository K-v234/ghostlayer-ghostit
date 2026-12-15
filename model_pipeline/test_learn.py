"""Controlled learning loop: data hygiene, candidate gates, forward (shadow) test, human-signed promotion, anti-rollback.
Run (repo root):  python -m unittest model_pipeline.test_learn -v"""
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
KEYS = tempfile.mkdtemp()
os.environ["GHOST_MODEL_KEYS_DIR"] = KEYS
os.environ.pop("GHOST_TRUST_DIR", None)

import numpy as np                                                       # noqa: E402

from inference import signing                                            # noqa: E402
from model_pipeline import learn as L                                    # noqa: E402

signing.generate_signing_keypair()
NAMES = L.features()
BASE = 1_800_000_000.0


def rows(n, start, seed=1, step=1.0):
    rng = np.random.default_rng(seed)
    X = rng.exponential(0.5, size=(n, len(NAMES)))
    return [{"ts": start + i * step, "v": [float(x) for x in X[i]]} for i in range(n)]


def write(path, recs, mode="w"):
    with open(path, mode) as f:
        for r in recs:
            f.write((json.dumps(r) if isinstance(r, dict) else r) + "\n")


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.fv = os.path.join(self.d, "fv.jsonl")
        self.out = os.path.join(self.d, "cands")
        self.models = os.path.join(self.d, "models")
        os.environ["GHOST_MODEL_STATE"] = os.path.join(self.d, "state.json")
        self.addCleanup(shutil.rmtree, self.d, True)

    def built(self, n=1500, **kw):
        write(self.fv, rows(n, BASE))
        return L.build(self.fv, self.out, now=BASE + n + 10, **kw)

    def shadowed(self, cand, n=300, seed=7):
        write(self.fv, rows(n, BASE + 5000, seed=seed), "a")
        return L.shadow(cand, self.fv, now=BASE + 9000)


class Data(Base):
    def test_bad_duplicate_untimestamped_and_incident_rows_are_dropped(self):
        good = rows(10, BASE)
        recs = good + [good[0], {"ts": BASE + 50, "v": [1.0] * 5}, {"ts": BASE + 51, "v": [float("inf")] + [0.0] * 16},
                       {"v": [0.0] * 17}, "not json", {"ts": BASE + 5000, "v": [0.1] * 17}, {"ts": BASE + 5100, "v": [0.2] * 17}]
        write(self.fv, recs)
        X, st = L.load_vectors(self.fv, 17, windows=[(BASE + 4900, BASE + 5000)], margin_s=300)
        self.assertEqual((st["bad"], st["duplicate"], st["no_timestamp"], st["near_incident"], st["used"]), (3, 1, 1, 2, 10))
        self.assertEqual(X.shape, (10, 17))

    def test_the_rotated_file_is_read_first(self):
        write(self.fv + ".1", rows(5, BASE))
        write(self.fv, rows(5, BASE + 100, seed=2))
        X, st = L.load_vectors(self.fv, 17)
        self.assertEqual(st["used"], 10)


class Build(Base):
    def test_enough_normal_data_gives_a_passing_unsigned_candidate(self):
        cand, rep = self.built()
        self.assertTrue(rep["passed"], rep)
        self.assertTrue(os.path.exists(os.path.join(cand, "candidate.onnx")))
        self.assertFalse(os.path.exists(os.path.join(cand, "candidate.onnx.sig")))
        self.assertLessEqual(rep["metrics"]["heldout_flag_rate"], 0.10)
        self.assertGreaterEqual(rep["metrics"]["probe_detect_rate"], 0.8)
        self.assertGreaterEqual(rep["metrics"]["onnx_match"], 0.99)
        self.assertEqual(rep["candidate_sha256"], L._sha(os.path.join(cand, "candidate.onnx")))

    def test_too_little_real_data_is_refused_with_a_reason_and_no_model(self):
        cand, rep = self.built(n=200)
        self.assertFalse(rep["passed"])
        self.assertIn("not enough real telemetry", rep["reason"])
        self.assertFalse(os.path.exists(os.path.join(cand, "candidate.onnx")))

    def test_windows_near_incidents_never_reach_training(self):
        write(self.fv, rows(1500, BASE))
        cand, rep = L.build(self.fv, self.out, windows=[(BASE + 100, BASE + 400)], margin_s=100, now=BASE + 2000)
        self.assertEqual(rep["data"]["near_incident"], 501)
        self.assertEqual(rep["data"]["used"], 999)

    def test_poisoned_data_fails_the_probe_gate(self):
        rng = np.random.default_rng(3)
        X = rng.exponential(0.5, size=(1500, 17))
        P = L.probes(NAMES)
        for i in range(0, 1500, 2):                         # half of the "normal" log is attack-shaped
            X[i] = P[rng.integers(0, len(P))] * rng.uniform(0.8, 1.2, size=17)
        write(self.fv, [{"ts": BASE + i, "v": [float(x) for x in X[i]]} for i in range(1500)])
        cand, rep = L.build(self.fv, self.out, now=BASE + 2000)
        self.assertFalse(rep["gates"]["probe_detect_ok"], rep["metrics"])
        self.assertFalse(rep["passed"])

    def test_the_incumbent_is_compared(self):
        write(self.fv, rows(1500, BASE))
        X, _ = L.load_vectors(self.fv, 17)
        inc = os.path.join(self.d, "incumbent.onnx")
        L._export(L._train(X[:800]), 17, inc)
        cand, rep = L.build(self.fv, self.out, incumbent=inc, now=BASE + 2000)
        self.assertIn("incumbent_probe_detect_rate", rep["metrics"])
        self.assertIn("detects_at_least_incumbent", rep["gates"])
        self.assertEqual(rep["metrics"]["incumbent_sha256"], L._sha(inc))


class AgentProbes(Base):
    def test_a_supplied_probe_file_replaces_the_built_in_probes_and_is_recorded(self):
        pf = os.path.join(self.d, "p.json")
        write(pf, [json.dumps({"probes": [{"name": "huge", NAMES[0]: 1000.0, NAMES[1]: 1000.0}, {"name": "huge2", NAMES[2]: 900.0, NAMES[3]: 900.0}]})])
        c, rep = self.built(probes_path=pf)
        self.assertEqual(rep["probes"]["count"], 2)
        self.assertEqual(rep["probes"]["file"], pf)
        self.assertEqual(rep["probes"]["sha256"], L._sha(pf))
        self.assertEqual(rep["metrics"]["probe_detect_rate"], 1.0)

    def test_the_built_in_probes_stay_the_default(self):
        c, rep = self.built()
        self.assertEqual(rep["probes"]["file"], "built-in")
        self.assertEqual(rep["probes"]["count"], 10)

    def test_agent_probes_keep_only_features_that_vary_and_scale_to_twice_the_largest_quiet_value(self):
        X = np.zeros((50, len(NAMES)))
        X[:, NAMES.index("proc_spawn_rate")] = np.linspace(0, 100, 50)
        X[:, NAMES.index("network_conn_rate")] = np.linspace(0, 30, 50)
        doc = L.agent_probes(X, NAMES)
        by = {p["name"]: p for p in doc["probes"]}
        self.assertEqual(by["reverse_shell_staging"], {"name": "reverse_shell_staging", "network_conn_rate": 60.0, "proc_spawn_rate": 200.0})
        self.assertNotIn("exfil_burst", by)                  # network_bytes_out never varied: one feature left, probe dropped
        self.assertIn("exfil_burst", doc["dropped"])
        for p in doc["probes"]:
            self.assertGreaterEqual(len(p) - 1, 2)
            for k in p:
                self.assertTrue(k == "name" or k in ("proc_spawn_rate", "network_conn_rate"))

    def test_agent_probes_command_writes_a_file_a_build_can_use(self):
        write(self.fv, rows(1500, BASE))
        out = os.path.join(self.d, "agent.json")
        self.assertEqual(L.main(["agent-probes", "--fv-log", self.fv, "--out", out]), 0)
        c, rep = L.build(self.fv, self.out, now=BASE + 1510, probes_path=out)
        self.assertEqual(rep["probes"]["count"], 10)
        self.assertTrue(rep["gates"]["probe_detect_ok"])


class Contamination(Base):
    def test_default_is_the_products_setting_and_is_recorded(self):
        c, rep = self.built()
        self.assertEqual(rep["contamination"], 0.05)

    def test_a_higher_value_makes_the_model_flag_more_and_is_recorded(self):
        c1, r1 = self.built(contamination=0.05)
        shutil.rmtree(self.out, True)
        c2, r2 = self.built(contamination=0.15)
        self.assertEqual(r2["contamination"], 0.15)
        self.assertGreater(r2["metrics"]["heldout_flag_rate"], r1["metrics"]["heldout_flag_rate"])

    def test_a_setting_that_flags_too_much_is_still_refused_by_the_held_out_gate(self):
        c, rep = self.built(contamination=0.3)
        self.assertGreater(rep["metrics"]["heldout_flag_rate"], L.MAX_FLAG_RATE)
        self.assertFalse(rep["gates"]["heldout_flag_rate_ok"])
        self.assertFalse(rep["passed"])

    def test_out_of_range_values_are_refused(self):
        for bad in (0, -0.1, 0.9):
            write(self.fv, rows(1500, BASE))
            with self.assertRaises(ValueError):
                L.build(self.fv, self.out, now=BASE + 1510, contamination=bad)


class Shadow(Base):
    def test_only_rows_logged_after_the_build_count(self):
        cand, rep = self.built()
        sh = self.shadowed(cand)
        self.assertEqual(sh["n_rows"], 300)
        self.assertEqual(sh["data"]["before_cutoff"], 1500)
        self.assertTrue(sh["passed"], sh)

    def test_too_few_forward_rows_fail(self):
        cand, rep = self.built()
        sh = self.shadowed(cand, n=50)
        self.assertFalse(sh["passed"])
        self.assertFalse(sh["gates"]["enough_new_rows"])

    def test_a_forward_period_the_model_flags_too_often_fails(self):
        cand, rep = self.built()
        rng = np.random.default_rng(9)
        odd = rng.exponential(60, size=(300, 17))
        write(self.fv, [{"ts": BASE + 6000 + i, "v": [float(x) for x in odd[i]]} for i in range(300)], "a")
        sh = L.shadow(cand, self.fv, now=BASE + 9000)
        self.assertFalse(sh["passed"])
        self.assertFalse(sh["gates"]["forward_flag_rate_ok"])


class Promotion(Base):
    def ready(self):
        cand, rep = self.built()
        self.shadowed(cand)
        return cand

    def test_refused_without_a_name_a_shadow_test_or_after_tampering(self):
        cand, rep = self.built()
        with self.assertRaisesRegex(L.PromotionRefused, "name"):
            L.promote(cand, "", "m", self.models)
        with self.assertRaisesRegex(L.PromotionRefused, "no shadow test"):
            L.promote(cand, "dana", "m", self.models)
        self.shadowed(cand)
        with open(os.path.join(cand, "candidate.onnx"), "ab") as f:
            f.write(b"x")
        with self.assertRaisesRegex(L.PromotionRefused, "does not match"):
            L.promote(cand, "dana", "m", self.models)
        self.assertFalse(os.path.exists(os.path.join(self.models, "m.onnx")))

    def test_a_failed_build_can_never_be_promoted(self):
        cand, rep = self.built(n=200)
        with self.assertRaisesRegex(L.PromotionRefused, "build gates"):
            L.promote(cand, "dana", "m", self.models)

    def test_promotion_signs_with_a_version_and_records_who(self):
        rec = L.promote(self.ready(), "dana", "m", self.models)
        self.assertEqual((rec["model_version"], rec["promoted_by"], rec["kind"]), (1, "dana", "promote"))
        path = os.path.join(self.models, "m.onnx")
        self.assertTrue(signing.verify_model(path))
        self.assertEqual(json.load(open(path + ".sig"))["manifest"]["model_version"], 1)
        self.assertEqual(len(open(os.path.join(self.models, "promotions.jsonl")).readlines()), 1)

    def test_a_lower_version_or_an_unversioned_file_is_refused_once_a_higher_one_was_accepted(self):
        cand = self.ready()
        L.promote(cand, "dana", "m", self.models)
        path = os.path.join(self.models, "m.onnx")
        signing.verify_model(path)                                    # version 1 accepted
        shutil.copy2(path, os.path.join(self.d, "v1.onnx")); shutil.copy2(path + ".sig", os.path.join(self.d, "v1.onnx.sig"))
        self.shadowed(cand, n=10, seed=11)                            # more forward rows are harmless
        L.promote(cand, "dana", "m", self.models)                     # version 2
        signing.verify_model(path)
        with self.assertRaisesRegex(signing.SecurityError, "ROLLBACK"):
            shutil.copy2(os.path.join(self.d, "v1.onnx"), os.path.join(self.d, "m.onnx"))
            shutil.copy2(os.path.join(self.d, "v1.onnx.sig"), os.path.join(self.d, "m.onnx.sig"))
            signing.verify_model(os.path.join(self.d, "m.onnx"))
        legacy = os.path.join(self.d, "legacy")
        os.makedirs(legacy)
        shutil.copy2(os.path.join(self.d, "v1.onnx"), os.path.join(legacy, "m.onnx"))
        signing.sign_model(os.path.join(legacy, "m.onnx"))            # no model_version
        with self.assertRaisesRegex(signing.SecurityError, "unversioned"):
            signing.verify_model(os.path.join(legacy, "m.onnx"))

    def test_models_that_were_never_versioned_still_verify(self):
        p = os.path.join(self.d, "old.onnx")
        open(p, "wb").write(b"model")
        signing.sign_model(p)
        self.assertTrue(signing.verify_model(p))
        self.assertTrue(signing.verify_model(p))

    def test_rollback_restores_the_previous_model_under_a_new_higher_version(self):
        cand = self.ready()
        first = L.promote(cand, "dana", "m", self.models)
        sha1 = first["sha256"]
        self.shadowed(cand, n=10, seed=12)
        L.promote(cand, "dana", "m", self.models)
        rec = L.rollback("erin", "m", self.models)
        self.assertEqual((rec["model_version"], rec["kind"], rec["restored_from"]), (3, "rollback", "m.onnx.v1"))
        self.assertTrue(signing.verify_model(os.path.join(self.models, "m.onnx")))
        with self.assertRaisesRegex(L.PromotionRefused, "name"):
            L.rollback("", "m", self.models)
        self.assertEqual(L._sha(os.path.join(self.models, "m.onnx")), rec["sha256"])
        self.assertEqual(rec["sha256"], sha1)

    def test_rollback_after_the_first_promotion_restores_the_model_that_was_in_place(self):
        inc = os.path.join(self.models, "m.onnx")
        os.makedirs(self.models, exist_ok=True)
        open(inc, "wb").write(b"incumbent model bytes")
        signing.sign_model(inc)                                       # the running model, signed without a version
        sha0 = L._sha(inc)
        first = L.promote(self.ready(), "dana", "m", self.models)
        self.assertEqual((first["model_version"], first["previous"]), (1, "m.onnx.v0"))
        self.assertNotEqual(L._sha(inc), sha0)
        rec = L.rollback("erin", "m", self.models)
        self.assertEqual((rec["model_version"], rec["kind"], rec["restored_from"]), (2, "rollback", "m.onnx.v0"))
        self.assertEqual(L._sha(inc), sha0)
        self.assertTrue(signing.verify_model(inc))

    def test_rollback_with_nothing_promoted_is_refused(self):
        with self.assertRaisesRegex(L.PromotionRefused, "no previous"):
            L.rollback("erin", "m", self.models)


if __name__ == "__main__":
    unittest.main()
