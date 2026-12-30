import math
import os
import unittest

import numpy as np

from model_pipeline.gie import family_eval as F
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie import snn_controls as SC
from model_pipeline.gie.test_gie_research_eval import Base as _Base


class Controls(_Base):
    def setUp(self):
        super().setUp()
        self.build_both()
        self.bh, self.bw = RC.load(self.bc)
        self.eh, self.ew = RC.load(self.ec)
        self.fit, self.cal = F.split_baseline(self.bw, "blocks")

    def _fit(self, variant, seed=7):
        c = SC.SnnVariant(variant, seed)
        c.fit(self.fit, self.bw)
        return c

    def test_seeds_are_the_ten_fixed_ones_and_include_the_earlier_seed(self):
        self.assertEqual(len(SC.SEEDS), 10)
        self.assertIn(7, SC.SEEDS)
        self.assertEqual(len(set(SC.SEEDS)), 10)

    def test_snn_variant_equals_the_unmodified_model_on_the_same_input(self):
        from snn.model import SNNModel
        c = self._fit("snn")
        fw = sorted(self.fit, key=lambda w: w["ws"])
        X = SC._x(fw)
        m = SNNModel(X.shape[1], n=256, k=min(16, max(2, len(fw) // 4)), seed=7).fit(X, SC._breaks([w["ws"] for w in fw]))
        ew = sorted(self.ew, key=lambda w: w["ws"])
        want = m.score(SC._x(ew), SC._breaks([w["ws"] for w in ew]))
        got = c.score_windows(ew)
        self.assertTrue(np.allclose(got, want, atol=1e-9))

    def test_zero_rec_has_no_recurrent_weights_and_the_same_input_weights(self):
        a, b = self._fit("snn"), self._fit("zero_rec")
        self.assertTrue(np.allclose(a.m.res.W_in, b.m.res.W_in))
        self.assertEqual(float(np.abs(b.m.res.W).sum()), 0.0)
        self.assertGreater(float(np.abs(a.m.res.W).sum()), 0.0)

    def test_reset_each_has_no_memory_but_the_full_model_has(self):
        r, f = self._fit("reset_each"), self._fit("snn")
        ws = sorted(self.ew, key=lambda w: w["ws"])
        k = 40
        alone = r.score_windows([ws[k]])[0]
        inseq = r.score_windows(ws[k - 5: k + 1])[-1]
        self.assertAlmostEqual(alone, inseq, places=9)                    # no history: the same window scores the same
        # a stretch of consecutive windows: the full model's score for the last one depends on what came before
        seg = ws[:12]
        self.assertTrue(all(seg[i + 1]["ws"] - seg[i]["ws"] <= F.WINDOW_S + 1e-6 for i in range(11)))
        a = f.score_windows(seg)[-1]
        b = f.score_windows(seg[-1:])[0]
        self.assertNotAlmostEqual(a, b, places=6)

    def test_shuffle_keeps_stretches_is_deterministic_and_changes_the_order(self):
        s = SC.SnnVariant("shuffled", 7)
        ws = [0.0, 15.0, 30.0, 45.0, 60.0, 500.0, 515.0, 530.0, 545.0]
        o1, o2 = s._stream_order(ws, 3), s._stream_order(ws, 3)
        self.assertEqual(o1, o2)
        self.assertEqual(sorted(o1[:5]), [0, 1, 2, 3, 4])                  # a break (gap > 2 windows) is never crossed
        self.assertEqual(sorted(o1[5:]), [5, 6, 7, 8])
        self.assertNotEqual(o1, list(range(9)))
        self.assertEqual(SC.SnnVariant("snn", 7)._stream_order(ws, 3), list(range(9)))

    def test_baselines_are_seedless_deterministic_and_labels_never_matter(self):
        for kind in SC.BASELINES:
            a = RE.evaluate(SC.SnnBaseline(kind), self.bw, self.ew, [50], boot=0)
            flipped = [dict(w, label=("benign" if w["label"] == "malicious" else "malicious")) for w in self.ew]
            b = RE.evaluate(SC.SnnBaseline(kind), self.bw, flipped, [50], boot=0)
            self.assertEqual(a["score_digest"], b["score_digest"], kind)
        a = RE.evaluate(SC.SnnVariant("snn", 11), self.bw, self.ew, [50], boot=0)
        b = RE.evaluate(SC.SnnVariant("snn", 11), self.bw, self.ew, [50], boot=0)
        self.assertEqual(a["score_digest"], b["score_digest"])
        c = RE.evaluate(SC.SnnVariant("snn", 13), self.bw, self.ew, [50], boot=0)
        self.assertNotEqual(a["score_digest"], c["score_digest"])

    def test_verdict_rule_says_not_shown_without_a_clear_paired_advantage_and_shown_with_one(self):
        seeds = 10
        flat = [0.55] * seeds
        boot0 = {"mean_diff": 0.0, "ci95": [-0.05, 0.05]}
        shown, why = SC.temporal_verdict([0.55 + 0.001 * i for i in range(seeds)], [flat, flat], [boot0, boot0])
        self.assertFalse(shown)
        self.assertEqual(len(why), 2)
        big = [0.70] * seeds
        boot1 = {"mean_diff": 0.15, "ci95": [0.10, 0.20]}
        self.assertTrue(SC.temporal_verdict(big, [flat, flat], [boot1, boot1])[0])
        self.assertFalse(SC.temporal_verdict(big, [flat, big], [boot1, boot0])[0])          # must beat BOTH controls
        flat = [0.55] * seeds
        self.assertFalse(SC.temporal_verdict(big, [flat, flat], [boot0, boot0])[0])         # margin met but the paired interval includes zero
        mixed = [0.9] * 5 + [0.4] * 5                                                        # mean 0.65 (margin met), interval fine, but ahead in only 5 of 10 seeds
        self.assertFalse(SC.temporal_verdict(mixed, [flat, flat], [boot1, boot1])[0])
        ok, _ = SC.beats_baseline([0.7] * 10, 0.6, boot1, 30, 20, 100.0, 200.0)
        self.assertTrue(ok)
        self.assertFalse(SC.beats_baseline([0.7] * 10, 0.6, boot1, 10, 20, 100.0, 200.0)[0])   # recall below the baseline
        self.assertFalse(SC.beats_baseline([0.7] * 10, 0.69, boot1, 30, 20, 100.0, 200.0)[0])  # margin below 0.03

    def test_paired_bootstrap_is_reproducible_and_detects_a_real_difference(self):
        rng = np.random.default_rng(0)
        n = 200
        y = [i % 2 == 0 for i in range(n)]
        good = [(2.0 if v else 0.0) + rng.normal(0, 0.5) for v in y]
        bad = list(rng.normal(0, 1, n))
        groups = [(i // 4, 0) for i in range(n)]
        a = SC.paired_run_bootstrap([good], [bad], y, groups, B=60)
        b = SC.paired_run_bootstrap([good], [bad], y, groups, B=60)
        self.assertEqual(a, b)
        self.assertGreater(a["ci95"][0], 0)

    def test_earlier_numbers_apply_to_the_windows_captures_only(self):
        self.assertEqual(SC.earlier_for("windows")["seed"], 7)
        self.assertIsNone(SC.earlier_for("linux"))
        res = SC.run(self.bc, self.ec, budgets=(50.0,), seeds=(7, 11), boot=0)
        fam = res["per_family"]["50.0"]
        self.assertEqual(set(fam), set(SC.VARIANTS) | set(SC.BASELINES))
        for c, d in fam.items():
            for k, v in d.items():
                self.assertLessEqual(v["min"], v["median"])
                self.assertLessEqual(v["median"], v["max"])
                self.assertLessEqual(v["max"], v["of"])
        res2 = dict(res, platform="windows", earlier_snn_eval=SC.earlier_for("windows"))
        self.assertIn("Reproduction check", SC.render(res2))

    def test_end_to_end_report_has_every_part_and_never_overwrites(self):
        res = SC.run(self.bc, self.ec, budgets=(50.0,), seeds=(7, 11), boot=30)
        text = SC.render(res)
        for part in ("TEMPORAL MEMORY", "SNN vs strongest conventional baseline", "Per attack family, budget", "LIMITS", "NOT eligible"):
            self.assertIn(part, text.replace("NOT eligible whatever", "NOT eligible"))
        self.assertNotIn("Reproduction check", text)                 # these caches are not the Windows captures: nothing to reproduce
        self.assertIsNone(res["earlier_snn_eval"])
        self.assertIn("one linux machine", text)                    # the promotion line names the platform of the run, not a constant
        self.assertNotIn("of 60;", text)
        self.assertEqual(set(res["variants"]), set(SC.VARIANTS))
        self.assertEqual(set(res["baselines"]), set(SC.BASELINES))
        j = os.path.join(self.d, "e3.json")
        self.assertEqual(SC.main(["--base-cache", self.bc, "--eval-cache", self.ec, "--budgets", "50", "--boot", "20", "--json", j]), 0)
        self.assertEqual(SC.main(["--base-cache", self.bc, "--eval-cache", self.ec, "--budgets", "50", "--boot", "20", "--json", j]), 2)


if __name__ == "__main__":
    unittest.main()
