"""GIE-03/04 tests: label policy, manifests, deterministic synthetic build, leakage-safe splits, reproducible benchmark reports."""
import copy
import json
import os
import sys
import tempfile
import pickle
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from model_pipeline.gie import bench, dataset as D, lab, splits as S  # noqa: E402


def good_row(**over):
    rec = D.FR.writer_record_v2({n: 1.0 for n in D.FR.NAMES_V2}, {n: True for n in D.FR.NAMES_V2}, 1790000000.0, "observed", (), machine_id="h1", platform="linux")
    row = dict(rec, label="benign", label_provenance={"kind": "ground_truth_scenario", "evidence": "run 1"}, host_id="h1", scenario_id="s#1", family="office")
    row.update(over)
    return row


class Labels(unittest.TestCase):
    def bad(self, reason, **over):
        with self.assertRaises(D.BadRow) as c:
            D.parse_row(good_row(**over))
        self.assertEqual(c.exception.reason, reason)

    def test_ground_truth_observed_is_trusted(self):
        self.assertTrue(D.parse_row(good_row()).trusted)

    def test_untrusted_kinds_load_but_are_not_trusted(self):
        for k in ("rule_derived", "weak"):
            r = D.parse_row(good_row(label_provenance={"kind": k}))
            self.assertFalse(r.trusted, k)

    def test_uncertain_and_not_applicable_are_never_trusted(self):
        for lab_ in ("uncertain", "not_applicable"):
            self.assertFalse(D.parse_row(good_row(label=lab_)).trusted)

    def test_a_models_prediction_is_refused_as_a_label(self):
        self.bad("model_prediction_is_not_a_label", label_provenance={"kind": "model_predicted"})

    def test_bad_rows(self):
        self.bad("bad_label", label="evil")
        self.bad("no_label_provenance", label_provenance=None)
        self.bad("unknown_provenance_kind", label_provenance={"kind": "vibes"})
        self.bad("review_without_reviewer_or_evidence", label_provenance={"kind": "analyst_reviewed"})
        self.bad("no_scenario_id", scenario_id="")
        self.bad("synthetic_label_on_non_synthetic_sample", label_provenance={"kind": "synthetic"})
        self.bad("record_wrong_length", v=[1.0])

    def test_synthetic_samples_can_never_be_trusted_even_with_a_ground_truth_label_claim(self):
        rec = D.FR.writer_record_v2({n: 1.0 for n in D.FR.NAMES_V2}, {n: True for n in D.FR.NAMES_V2}, 1790000000.0, "synthetic", (), machine_id="h1")
        with self.assertRaises(D.BadRow):
            D.parse_row(dict(rec, label="malicious", label_provenance={"kind": "ground_truth_scenario"}, host_id="h1", scenario_id="s"))

    def test_malformed_or_unlabelled_rows_never_enter_the_corpus(self):
        p = os.path.join(tempfile.mkdtemp(), "r.jsonl")
        lines = [json.dumps(good_row()), "garbage", json.dumps({"ts": 1.0, "v": [0.0] * 17}), json.dumps(good_row(label=None)), json.dumps(good_row())]
        open(p, "w").write("\n".join(lines) + "\n")
        rows, st = D.load_rows(p)
        self.assertEqual((st["read"], st["accepted"], st["trusted"]), (5, 1, 1))
        self.assertEqual(st["rejected"]["duplicate"], 1)


class Manifest(unittest.TestCase):
    def test_build_is_deterministic_and_verifies(self):
        a, b = tempfile.mkdtemp(), tempfile.mkdtemp()
        ma, mb = lab.build_dataset(a, seed=3, runs_per_scenario=2, windows_per_run=10), lab.build_dataset(b, seed=3, runs_per_scenario=2, windows_per_run=10)
        self.assertEqual(ma["files"], mb["files"]); self.assertEqual(ma["manifest_sha256"], mb["manifest_sha256"])
        self.assertEqual(D.verify_dataset(a)["sample_count"], ma["sample_count"])
        self.assertNotEqual(lab.build_dataset(tempfile.mkdtemp(), seed=4, runs_per_scenario=2, windows_per_run=10)["files"], ma["files"])

    def test_synthetic_data_says_so_and_allows_no_claims(self):
        m = lab.build_dataset(tempfile.mkdtemp(), runs_per_scenario=2, windows_per_run=6)
        self.assertEqual(m["source_kind"], "synthetic"); self.assertFalse(m["claims_allowed"]); self.assertEqual(m["trusted_sample_count"], 0)
        self.assertTrue(any("SYNTHETIC" in x for x in m["limitations"]))

    def test_tampering_is_detected(self):
        d = tempfile.mkdtemp(); lab.build_dataset(d, runs_per_scenario=2, windows_per_run=6)
        p = os.path.join(d, "rows.jsonl"); s = open(p).read().replace('"label": "benign"', '"label": "malicious"', 1); open(p, "w").write(s)
        with self.assertRaises(ValueError):
            D.verify_dataset(d)
        d2 = tempfile.mkdtemp(); lab.build_dataset(d2, runs_per_scenario=2, windows_per_run=6)
        mp = os.path.join(d2, "manifest.json"); m = json.load(open(mp)); m["claims_allowed"] = True; json.dump(m, open(mp, "w"))
        with self.assertRaises(ValueError):
            D.verify_dataset(d2)

    def test_a_synthetic_manifest_refuses_real_samples(self):
        rec = D.FR.import_record(D.FR.writer_record_v2({n: 1.0 for n in D.FR.NAMES_V2}, {n: True for n in D.FR.NAMES_V2}, 1.0, "observed", (), machine_id="h"))
        r = D.Row(rec, "benign", {"kind": "ground_truth_scenario"}, "h", "s", "f", "")
        with self.assertRaises(ValueError):
            D.write_dataset(tempfile.mkdtemp(), [r], dataset_id="x", version="1", source_kind="synthetic", license="", source="", schema_id="ghost.behaviour.v2", transformations=[], limitations=[])


class Splits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = lab.build_rows(seed=7, windows_per_run=6, runs_per_scenario=5)

    def test_no_run_is_cut_and_holdout_families_are_unseen(self):
        sp = S.split_rows(self.rows, 7, ("c2", "patching"))
        self.assertTrue(S.assert_no_leakage(sp, ("c2", "patching")))
        self.assertTrue(all(r.family in ("c2", "patching") for r in sp["holdout"]) and sp["holdout"])
        self.assertEqual(sum(len(v) for v in sp.values()), len(self.rows))

    def test_leakage_is_caught(self):
        sp = S.split_rows(self.rows, 7)
        sp["test"].append(sp["train"][0])
        with self.assertRaises(AssertionError):
            S.assert_no_leakage(sp)
        sp = S.split_rows(self.rows, 7, ("c2",)); sp["train"].append(sp["holdout"][0])
        with self.assertRaises(AssertionError):
            S.assert_no_leakage(sp, ("c2",))

    def test_split_is_deterministic_and_stratified(self):
        a, b = S.split_rows(self.rows, 7), S.split_rows(self.rows, 7)
        self.assertEqual([r.scenario_id for r in a["test"]], [r.scenario_id for r in b["test"]])
        self.assertTrue(any(r.label == "malicious" for r in a["test"]) and any(r.label == "malicious" for r in a["val"]))


class Bench(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); lab.build_dataset(cls.d, runs_per_scenario=5, windows_per_run=20)

    def test_two_runs_give_the_same_metrics_and_the_report_carries_provenance(self):
        a = bench.run(self.d, tempfile.mkdtemp(), 7, ("c2",)); b = bench.run(self.d, tempfile.mkdtemp(), 7, ("c2",))
        for n in a["candidates"]:
            self.assertEqual(a["candidates"][n]["test"], b["candidates"][n]["test"]); self.assertEqual(a["candidates"][n]["model_sha256"], b["candidates"][n]["model_sha256"])
        for k in ("commit", "python", "numpy", "scikit_learn"):
            self.assertIn(k, a["environment"])
        self.assertEqual(a["dataset"]["manifest_sha256"], D.verify_dataset(self.d)["manifest_sha256"]); self.assertEqual(a["split"]["seed"], 7)

    def test_synthetic_report_claims_nothing(self):
        out = tempfile.mkdtemp(); r = bench.run(self.d, out, 7)
        self.assertFalse(r["claims_allowed"]); self.assertIn("MECHANICS ONLY", r["verdict"])
        self.assertIn("MECHANICS ONLY", open(os.path.join(out, "report.md")).read()); self.assertTrue(os.path.exists(os.path.join(out, "report.json")))

    def test_baselines_are_present_and_the_trivial_one_detects_nothing(self):
        r = bench.run(self.d, tempfile.mkdtemp(), 7)
        self.assertEqual(set(r["candidates"]), {"always_benign", "robust_zscore", "feature_calibrated_z", "isolation_forest"})
        self.assertEqual(r["candidates"]["always_benign"]["test"]["recall"], 0.0)

    def test_metrics_include_the_required_views(self):
        t = bench.run(self.d, tempfile.mkdtemp(), 7)["candidates"]["robust_zscore"]["test"]
        for k in ("precision", "recall", "recall_ci95", "f1", "pr_auc", "false_positives_per_endpoint_day", "by_family_malicious", "by_platform",
                  "by_benign_workload", "detection_latency_s", "alerts_total", "n_malicious", "n_benign"):
            self.assertIn(k, t)

    def test_fit_uses_only_benign_training_windows(self):
        seen = {}
        orig = bench.RobustZ.fit
        def spy(self_, X, M):
            seen["n"] = len(X); return orig(self_, X, M)
        bench.RobustZ.fit = spy
        try:
            r = bench.run(self.d, tempfile.mkdtemp(), 7)
        finally:
            bench.RobustZ.fit = orig
        rows, _ = D.load_rows(os.path.join(self.d, "rows.jsonl"))
        sp = S.split_rows(rows, 7)
        self.assertEqual(seen["n"], sum(1 for x in sp["train"] if x.label == "benign"))

    def test_too_little_benign_data_is_blocked_not_faked(self):
        d = tempfile.mkdtemp(); lab.build_dataset(d, runs_per_scenario=1, windows_per_run=2)
        with self.assertRaises(SystemExit):
            bench.run(d, tempfile.mkdtemp(), 7)


class TestSplitFloor(unittest.TestCase):
    def test_three_runs_per_group_reach_train_val_and_test(self):
        class R:
            def __init__(s, fam, lab, run): s.family, s.label, s.scenario_id = fam, lab, run
        rows = []
        for fam, lab in (("dev_build", "benign"), ("office", "benign"), ("ransomware_like", "malicious")):
            for k in range(3):
                rows += [R(fam, lab, "%s#%d" % (fam, k))] * 5 + [R(fam, "uncertain", "%s#%d" % (fam, k))] * 4
        for seed in (1, 7, 99):
            sp = S.split_rows(rows, seed)
            S.assert_no_leakage(sp)
            for name in ("train", "val", "test"):
                self.assertEqual({r.family for r in sp[name]}, {"dev_build", "office", "ransomware_like"}, (seed, name))


class TestFeatureCalibrated(unittest.TestCase):
    def test_a_quiet_feature_rise_is_seen_when_a_noisy_feature_sets_the_global_threshold(self):
        import numpy as np
        rng = np.random.RandomState(1)
        n = 200
        X = np.column_stack([rng.normal(50, 1.0, n), rng.normal(10, 5, n)])          # col 0 quiet, col 1 noisy
        X[::10, 1] += 200                                                              # the noisy one has big benign bursts
        M = np.ones_like(X, dtype=bool)
        plain, cal = bench.RobustZ().fit(X, M), bench.FeatureCalibratedZ().fit(X, M)
        thr_plain = float(np.quantile(plain.score(X, M), 0.99)); thr_cal = float(np.quantile(cal.score(X, M), 0.99))
        attack = np.array([[58.0, 10.0]]); am = np.ones_like(attack, dtype=bool)       # 8 sigma on the quiet feature only
        self.assertLess(plain.score(attack, am)[0], thr_plain)                           # masked by the noisy benign bursts
        self.assertGreater(cal.score(attack, am)[0], thr_cal)                            # seen
        self.assertEqual(len(pickle.loads(cal.blob())), 4)

class TestExplainPersistence(unittest.TestCase):
    class R:
        def __init__(self, run, ts, label):
            self.scenario_id, self.label = run, label
            self.record = type("Rec", (), {"ts": ts})()

    def test_k_of_n_flags_a_window_only_after_enough_anomalies_inside_the_same_run(self):
        from model_pipeline.gie import explain as X
        rows = [self.R("a", t, "benign") for t in range(5)] + [self.R("b", t, "malicious") for t in range(5)]
        raw = [False, True, False, False, False] + [False, True, True, True, False]
        fl = X.persistent_flags(rows, raw, 2, 3)
        self.assertEqual(list(fl[:5]), [False, False, False, False, False])           # one isolated spike in run a never reaches 2 of 3
        self.assertEqual(list(fl[5:]), [False, False, True, True, True])              # sustained anomalies in run b do; the last window still has 2 of the last 3
        fb, nb, dm, nm, delay = X.run_level(rows, fl)
        self.assertEqual((fb, nb, dm, nm, delay), (0, 1, 1, 1, 2.0))

    def test_tuned_threshold_ignores_one_odd_benign_window(self):
        from model_pipeline.gie import explain as X
        import numpy as np
        rows = [self.R("a", t, "benign") for t in range(10)]
        sc = np.array([1.0, 1, 1, 1, 50.0, 1, 1, 1, 1, 1])                     # one huge blip
        self.assertEqual(float(X.persistent_scores(rows, sc, 1, 1).max()), 50.0)  # single-window rule: the blip is the maximum
        self.assertEqual(float(X.persistent_scores(rows, sc, 2, 3).max()), 1.0)   # 2-of-3: a lone blip never counts
        sc2 = np.array([1.0, 1, 1, 1, 50.0, 40.0, 1, 1, 1, 1])                 # two in a row do
        self.assertEqual(float(X.persistent_scores(rows, sc2, 2, 3).max()), 40.0)

    def test_explain_runs_on_a_dataset_and_reports_the_rules(self):
        from model_pipeline.gie import explain as X
        d = tempfile.mkdtemp()
        lab.build_dataset(d, seed=3)
        out = X.explain(d, holdout=("c2",), quantiles=(0.99,), rules=((1, 1), (2, 3)))
        self.assertIn("threshold (99th pct", out)
        self.assertIn("1 of last 1", out)
        self.assertIn("2 of last 3", out)



if __name__ == "__main__":
    unittest.main()
