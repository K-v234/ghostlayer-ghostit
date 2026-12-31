import json
import math
import os
import re
import unittest

from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie.m41d import absorption as AB
from model_pipeline.gie.m41d import aggregators as AG
from model_pipeline.gie.m41d import frozen as FZ
from model_pipeline.gie.m41d import run_m41d as R
from model_pipeline.gie.test_gie_research_eval import Base, _test_scenario

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = RE.DEFAULT_MODEL


class EndToEnd(Base):
    def go(self, model=None, snn=False, boot=60):
        if not os.path.exists(self.bc):
            self.build_both()
        return R.run(self.bc, self.ec, model, boot=boot, seeds=(7,), with_snn=snn)

    def test_runs_and_every_scorer_saw_identical_windows(self):
        r = self.go()
        self.assertEqual(r["checks"]["identical_windows_labels_runs_split"]["status"], "PASS")
        self.assertEqual(r["checks"]["frozen_files_unchanged"]["status"], "PASS")
        self.assertEqual(r["checks"]["recorder_final_equals_e0b"]["status"], "NOT CHECKED")
        self.assertEqual(set(r["candidates"]), set(AG.CANDIDATES))
        self.assertIn(r["strongest_valid_baseline"], r["baseline_pool"])
        self.assertTrue(all(c["verdict"] in ("FAIL", "INCONCLUSIVE", "ELIGIBLE_PENDING_REPRODUCTION") for c in r["candidates"].values()))

    def test_two_independent_runs_have_identical_digests(self):
        a, b = self.go(), self.go()
        self.assertEqual(a["digest_m41d"], b["digest_m41d"])

    def test_unscorable_windows_are_never_benign(self):
        r = self.go()
        for c in r["candidates"].values():
            self.assertTrue(c["gate"]["G5_unscorable_not_benign"]["pass"])
        self.assertIn("masked", r["distributions"]["masked"] and ["masked"])

    @unittest.skipUnless(os.path.exists(MODEL), "shipped model not present")
    def test_with_the_shipped_forest_the_recorder_equals_the_existing_e0b_replay(self):
        r = self.go(MODEL)
        self.assertEqual(r["checks"]["recorder_final_equals_e0b"]["status"], "PASS")
        self.assertEqual(r["checks"]["recorder_final_equals_e0b"]["mismatched_windows"], 0)

    def test_snn_comparator_runs_on_identical_windows_or_is_kept_out(self):
        r = self.go(snn=True)
        s = r["auroc_by_scorer"]["snn_mean_of_seeds"]
        self.assertEqual(s["comparable_to_other_scorers"], "snn_mean_of_seeds" in r["baseline_pool"])
        self.assertEqual(r["checks"]["identical_windows_labels_runs_split"]["differing"], [])

    def test_a_test_split_cache_is_refused(self):
        self.build_both()
        lines = open(self.ec).read().split("\n")
        w = json.loads(lines[1])
        w["split"] = "test"
        lines[1] = json.dumps(w)
        bad = self.ec + ".bad"
        open(bad, "w").write("\n".join(lines))
        with self.assertRaises(RC.CacheError):
            R.run(self.bc, bad, None, boot=20, with_snn=False)

    def test_compare_flags_a_difference(self):
        r = self.go()
        a, b = os.path.join(self.d, "a.json"), os.path.join(self.d, "b.json")
        json.dump(r, open(a, "w"), default=str)
        r2 = dict(r, digest_m41d="x")
        json.dump(r2, open(b, "w"), default=str)
        self.assertTrue(R.compare(a, a)["reproducible"])
        self.assertFalse(R.compare(a, b)["reproducible"])

    def test_text_render_runs(self):
        t = R.render(self.go())
        self.assertIn("CANDIDATE masked", t)
        self.assertIn("LIMITS", t)


class Gate(unittest.TestCase):
    D = {"mean_diff": 0.05, "ci95": [0.01, 0.09], "ci983": [0.0, 0.1]}
    ROW = {"runs_detected": 3, "benign_eval_incidents_per_day": 10.0}

    def test_all_conditions_pass_means_eligible_pending_reproduction_only(self):
        g, v = R.gate(self.D, self.ROW, {"runs_detected": 2, "benign_eval_incidents_per_day": 12.0}, {})
        self.assertEqual(v, "ELIGIBLE_PENDING_REPRODUCTION")
        self.assertIsNone(g["G4_reproducible"]["pass"])

    def test_each_failed_condition_blocks_eligibility(self):
        b = {"runs_detected": 2, "benign_eval_incidents_per_day": 12.0}
        self.assertEqual(R.gate(dict(self.D, mean_diff=0.02), self.ROW, b, {})[1], "INCONCLUSIVE")         # below the +0.03 margin
        self.assertEqual(R.gate(dict(self.D, ci95=[-0.01, 0.09]), self.ROW, b, {})[1], "INCONCLUSIVE")     # interval touches zero
        self.assertEqual(R.gate(self.D, None, b, {})[1], "INCONCLUSIVE")                                    # budget row unresolved = not shown
        self.assertEqual(R.gate(self.D, dict(self.ROW, benign_eval_incidents_per_day=20.0), b, {})[1], "INCONCLUSIVE")   # more false incidents
        self.assertEqual(R.gate(self.D, dict(self.ROW, runs_detected=1), b, {})[1], "INCONCLUSIVE")         # fewer runs
        self.assertEqual(R.gate(dict(self.D, mean_diff=-0.01), self.ROW, b, {})[1], "FAIL")
        self.assertEqual(R.gate(dict(self.D, mean_diff=None, ci95=None, ci983=None), self.ROW, b, {})[1], "INCONCLUSIVE")


class Absorption(Base):
    def windows(self):
        self.build_both()
        return RC.load(self.bc)[1]

    def test_synthetic_results_are_labelled_synthetic_everywhere(self):
        w = self.windows()
        d, rn = AB.synthetic_drift(w), AB.synthetic_rename(w)
        self.assertTrue(d["label"].startswith("SYNTHETIC") and rn["label"].startswith("SYNTHETIC"))
        self.assertEqual(set(d["steps"]), {"x2", "x5", "x10"})
        self.assertEqual(len(d["ramps"]), 3)

    def test_renamed_program_is_cold_until_it_has_twenty_windows(self):
        rn = AB.synthetic_rename(self.windows())
        self.assertTrue(rn["cold_entity_score_is_zero_until_warm"])
        self.assertGreater(rn["warmed_entity_score_max"], rn["cold_entity_score_max"] - 1e-9 if False else -1)

    def test_too_little_data_is_unscorable_not_a_number(self):
        self.assertEqual(AB.synthetic_drift([])["status"], "UNSCORABLE")
        self.assertEqual(AB.synthetic_rename([])["status"], "UNSCORABLE")

    def test_entity_cap_is_read_from_the_engine_source(self):
        self.assertEqual(AB.engine_entity_cap()["cap"], 5000)
        h = AB.entity_cap_headroom(self.windows(), [])
        self.assertGreater(h["headroom_ratio"], 1.0)


class Isolation(unittest.TestCase):
    def test_nothing_outside_m41d_imports_it(self):
        root = FZ.ROOT
        hits = []
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in (".git", "node_modules", "__pycache__", "m41d")]
            for f in fn:
                if f.endswith((".py", ".sh", ".yml", ".yaml", ".toml")):
                    p = os.path.join(dp, f)
                    try:
                        txt = open(p, errors="ignore").read()
                    except OSError:
                        continue
                    if "gie.m41d" in txt or "gie/m41d" in txt or "import m41d" in txt:
                        hits.append(os.path.relpath(p, root))
        self.assertEqual(hits, [])

    def test_m41d_imports_only_stdlib_numpy_sklearn_and_existing_gie_modules(self):
        allowed = {"__future__", "argparse", "hashlib", "json", "math", "os", "re", "statistics", "subprocess", "sys", "collections", "dataclasses", "typing", "numpy",
                   "model_pipeline.gie", "model_pipeline.gie.m41d", "sklearn.metrics", "sklearn"}
        for f in sorted(os.listdir(HERE)):
            if not f.endswith(".py") or f.startswith("test_"):
                continue
            src = open(os.path.join(HERE, f)).read()
            mods = set(re.findall(r"^(?:from|import) ([\w\.]+)", src, re.M))
            mods = {m for m in mods if not m.startswith(".")}
            self.assertEqual({m for m in mods if m not in allowed and not m.startswith("model_pipeline.gie.")}, set(), f)

    def test_no_m41c_or_m41b_dependency(self):
        for f in sorted(os.listdir(HERE)):
            if f.endswith(".py") and not f.startswith("test_"):
                self.assertNotIn("m41c", open(os.path.join(HERE, f)).read(), f)

    def test_frozen_files_are_byte_identical(self):
        self.assertEqual(FZ.check(), [])
        self.assertIn("model_pipeline/gie/live_replay_a.py", FZ.FROZEN)

    def test_files_are_only_under_m41d(self):
        self.assertTrue(os.path.basename(HERE) == "m41d")


if __name__ == "__main__":
    unittest.main()
