import os
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import family_eval as F
from model_pipeline.gie import snn_eval as S
from model_pipeline.gie.test_gie_family_eval import HOST, ROOT, T0, mk_events, write


class SnnEval(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.tr_ev, self.tr_cap = os.path.join(self.d, "tr.jsonl"), os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, mk_events(np.random.default_rng(3), T0, 160))
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 160 * 15 + 1}])
        E0 = T0 + 100000
        self.ev_ev, self.ev_cap = os.path.join(self.d, "ev.jsonl"), os.path.join(self.d, "evc.jsonl")
        write(self.ev_ev, mk_events(np.random.default_rng(4), E0, 120, attack_buckets=(62, 64, 66)))
        write(self.ev_cap, [
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 - 1},
            {"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 + 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1", "pid": ROOT},
            {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + 70 * 15 - 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1"},
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 + 90 * 15 + 0.5}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 120 * 15 - 0.5}])

    def run_compare(self, **kw):
        return S.compare(self.tr_ev, self.tr_cap, self.ev_ev, self.ev_cap, HOST, "linux", **kw)

    def test_same_windows_split_and_budgets_as_the_other_scorers(self):
        r = self.run_compare(budgets=(25, 400))
        fit, cal = F.split_baseline(F.collect_baseline(self.tr_ev, self.tr_cap, HOST, "linux"))
        self.assertEqual((r["fit_windows"], r["calibration_windows"]), (len(fit), len(cal)))
        self.assertEqual(r["attack_runs"], 1)
        self.assertEqual(set(r["budgets"]), {"25", "400"})
        for row in r["budgets"].values():
            self.assertEqual(set(row), {"host", "flow", "snn"})
            for v in row.values():
                self.assertTrue(0 <= v["runs_detected"] <= v["runs"])

    def test_threshold_comes_from_benign_calibration_only_and_respects_the_budget(self):
        r = self.run_compare(budgets=(25,))
        v = r["budgets"]["25"]["snn"]
        self.assertLessEqual(v["calibration_alerts_per_day"], 25 + 1e-9)
        fit, cal = F.split_baseline(F.collect_baseline(self.tr_ev, self.tr_cap, HOST, "linux"))
        _, cal_scores = S.fit_snn(fit, cal)
        thr, _ = F.threshold_for_budget(cal_scores, len(cal) * F.WINDOW_S, 25)
        self.assertEqual(v["threshold"], thr)          # exactly the benign-calibration threshold, nothing taken from the eval windows

    def test_deterministic_and_writes_no_files(self):
        before = sorted(os.listdir(self.d))
        a, b = self.run_compare(), self.run_compare()
        self.assertEqual(a, b)
        self.assertEqual(sorted(os.listdir(self.d)), before)

    def test_breaks_reset_state_only_at_real_gaps(self):
        w = F.WINDOW_S
        self.assertEqual(S._breaks([0, w, 2 * w, 3 * w]), [])
        self.assertEqual(S._breaks([0, w, 10 * w, 11 * w]), [2])

    def test_text_names_limits_and_misses(self):
        t = S.text(self.run_compare())
        self.assertIn("limits:", t)
        self.assertIn("one machine", t)
        self.assertIn("detected", t)


if __name__ == "__main__":
    unittest.main()
