"""python3 -m unittest snn.test_snn   (needs numpy). Covers the SNN's behaviour and its fail-safe properties (section 15 neuromorphic)."""
import json, os, tempfile, unittest

import numpy as np

from snn import evaluate as ev, model as M
from snn.baselines import Mahalanobis
from snn.lif import Reservoir

D = 8


def benign(T, seed=0):
    rng = np.random.default_rng(seed); base = rng.uniform(50, 500, D)
    return rng.poisson(base * (1 + 0.2 * np.sin(np.arange(T)[:, None] / 30.0)))


class Reservoir_(unittest.TestCase):
    def test_deterministic_for_a_seed_and_different_across_seeds(self):
        z = np.random.default_rng(1).normal(size=(40, D))
        a, b, c = Reservoir(D, 64, seed=3).run(z), Reservoir(D, 64, seed=3).run(z), Reservoir(D, 64, seed=4).run(z)
        self.assertTrue((a == b).all()); self.assertFalse((a == c).all())

    def test_spike_counts_are_bounded_and_activity_is_sparse_not_saturated(self):
        r = Reservoir(D, 128, seed=1); out = r.run(np.random.default_rng(2).normal(size=(200, D)))
        self.assertTrue(out.min() >= 0 and out.max() <= r.substeps)
        rate = float((out > 0).mean()); self.assertTrue(0.02 < rate < 0.9, rate)

    def test_extreme_input_cannot_blow_up_the_state(self):
        r = Reservoir(D, 64, seed=1); out = r.run(np.full((20, D), 1e9)); self.assertTrue(np.isfinite(out).all() and np.isfinite(r.v).all())
        self.assertTrue(out.max() <= r.substeps)


class Model(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.X = benign(1500); cls.m = M.SNNModel(D, n=96, k=8, seed=5).fit(cls.X[:1200])

    def test_a_clear_shift_scores_higher_than_benign(self):
        held, bad = self.X[1200:], self.X[1200:].copy(); bad[:, :4] *= 6
        self.assertGreater(ev.auroc(self.m.score(bad), self.m.score(held)), 0.95)

    def test_reset_at_a_gap_makes_a_segment_score_like_a_fresh_start(self):
        seg = self.X[1300:1340]; alone = self.m.score(seg); joined = self.m.score(np.vstack([self.X[1200:1300], seg]), breaks=[100])
        self.assertTrue(np.allclose(alone, joined[100:]))

    def test_artifact_round_trip_and_tamper_checks(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "snn"); side = self.m.save(p, {"note": "t"}); back = M.SNNModel.load(p, D)
            self.assertTrue(np.allclose(back.score(self.X[1200:1230]), self.m.score(self.X[1200:1230])))
            raw = open(p + ".npz", "rb").read(); open(p + ".npz", "wb").write(raw[:-1] + bytes([raw[-1] ^ 1]))
            with self.assertRaises(M.ModelError): M.SNNModel.load(p, D)                      # altered weights
            open(p + ".npz", "wb").write(raw)
            with self.assertRaises(M.ModelError): M.SNNModel.load(p, D + 1)                  # feature mismatch
            side["version"] = "snn-0"; json.dump(side, open(p + ".json", "w"))
            with self.assertRaises(M.ModelError): M.SNNModel.load(p, D)                      # version mismatch
            with self.assertRaises(M.ModelError): M.SNNModel.load(os.path.join(d, "missing"), D)


class FailSafe(unittest.TestCase):
    def setUp(self):
        X = benign(600); self.r = M.ShadowRunner(M.SNNModel(D, n=64, k=6, seed=2).fit(X)); self.ok = X[10]

    def test_bad_input_never_raises_and_never_changes_state(self):
        v0, s0 = self.r.model.res.v.copy(), self.r.model.res.s.copy()
        for bad in (None, "x", [], [1, 2], [np.nan] * D, [np.inf] * D, [-1] * D, np.zeros((2, D)), object()):
            self.assertIsNone(self.r.step(bad))
        self.assertTrue((self.r.model.res.v == v0).all() and (self.r.model.res.s == s0).all())
        self.assertEqual(self.r.stats["rejected_input"] + self.r.stats["errors"], 9)   # every bad input was refused or contained, none scored
        self.assertEqual(self.r.stats["scored"], 0)

    def test_a_crashing_model_is_contained(self):
        def boom(x): raise RuntimeError("model corrupted")
        self.r.model.score_step = boom
        self.assertIsNone(self.r.step(self.ok)); self.assertEqual(self.r.stats["errors"], 1)

    def test_valid_input_yields_typed_evidence_with_version_and_cost(self):
        e = self.r.step(self.ok, window_start=123)
        self.assertEqual((e["model_version"], e["window_start"]), (M.VERSION, 123)); self.assertTrue(np.isfinite(e["score"]) and e["cost_ms"] >= 0)

    def test_huge_counts_are_handled(self):
        e = self.r.step(np.full(D, 1e15)); self.assertTrue(e is None or np.isfinite(e["score"]))


class Eval(unittest.TestCase):
    def test_auroc(self):
        self.assertEqual(ev.auroc([2, 3], [0, 1]), 1.0); self.assertEqual(ev.auroc([0, 1], [2, 3]), 0.0); self.assertEqual(ev.auroc([1, 1], [1, 1]), 0.5)
        self.assertIsNone(ev.auroc([], [1]))

    def test_decision_rule_requires_a_margin_on_both_comparisons_and_no_worse_false_positives(self):
        mk = lambda a, b, f: {"auroc_vs_benign_controls": a, "auroc_vs_ordinary": b, "fpr_benign_controls": f}
        win = {"methods": {"snn": mk(0.95, 0.96, 0.0), "mahalanobis": mk(0.90, 0.91, 0.01)}}; self.assertTrue(ev.decide(win)["promote"])
        tie = {"methods": {"snn": mk(0.91, 0.96, 0.0), "mahalanobis": mk(0.90, 0.91, 0.01)}}; self.assertFalse(ev.decide(tie)["promote"])
        fp = {"methods": {"snn": mk(0.95, 0.96, 0.2), "mahalanobis": mk(0.90, 0.91, 0.01)}}; self.assertFalse(ev.decide(fp)["promote"])

    def test_baseline_runs_on_the_same_data(self):
        X = benign(300); self.assertEqual(Mahalanobis().fit(X[:200]).score(X[200:]).shape, (100,))


if __name__ == "__main__":
    unittest.main()


class ShadowReport(unittest.TestCase):
    def test_agreement_counts_and_unavailable_are_separate(self):
        from snn.shadow_report import summarise
        rows = [{"status": "ok", "t": 0, "score": 1.0, "flag": True, "live_alerts": 1, "threshold": 2.0},
                {"status": "ok", "t": 10, "score": 3.0, "flag": True, "live_alerts": 0, "threshold": 2.0},
                {"status": "ok", "t": 20, "score": 0.5, "flag": False, "live_alerts": 2, "threshold": 2.0},
                {"status": "ok", "t": 30, "score": 0.4, "flag": False, "live_alerts": 0, "threshold": 2.0},
                {"status": "unavailable", "t": 40, "score": None}]
        r = summarise(rows)
        self.assertEqual(r["agreement"], {"both": 1, "snn_only": 1, "live_only": 1, "neither": 1})
        self.assertEqual((r["buckets_scored"], r["unavailable"], r["snn_flag_rate"]), (4, 1, 0.5))
