"""Unit tests for pairs.py, fusion.py and featurestudy.py. All data are SYNTHETIC (fixtures.py)."""
import math
import unittest
from unittest import mock

import numpy as np

from model_pipeline.gie import family_eval as F
from model_pipeline.gie.m42 import featurestudy as FS
from model_pipeline.gie.m42 import fixtures as X
from model_pipeline.gie.m42 import fusion as FU
from model_pipeline.gie.m42 import pairs as P
from model_pipeline.gie.m42 import vocab as V


def setup(**kw):
    base, ev = X.make(**kw)
    fit, cal = F.split_baseline(base, mode="blocks")
    data = P.Data(ev, cal, fit)
    sc = lambda k: {"cal": [w["_syn"][k] for w in cal], "ev": [w["_syn"][k] for w in ev]}
    return base, ev, data, sc


class Eligibility(unittest.TestCase):
    def test_informative_eligible_noise_not(self):
        _b, ev, data, sc = setup(seed=2, n_base=1200, ben_blocks=60, attack_runs=30)     # seed fixed: a percentile interval over few blocks can, rarely, clear 0.5 by chance
        e = P.eligibility({"A": sc("A")["ev"], "N": sc("N")["ev"]}, data, B=100)
        self.assertTrue(e["A"]["eligible"])
        self.assertFalse(e["N"]["eligible"])
        self.assertIn("not above", e["N"]["reason"])

    def test_constant_scorer_not_eligible(self):
        _b, ev, data, sc = setup()
        e = P.eligibility({"K": sc("K")["ev"]}, data, B=50)
        self.assertFalse(e["K"]["eligible"])

    def test_label_leak_is_flagged_and_excluded(self):
        _b, ev, data, sc = setup()
        e = P.eligibility({"L": sc("L")["ev"]}, data, B=50)
        self.assertTrue(e["L"]["suspicious_perfect_separation"])
        self.assertFalse(e["L"]["eligible"])
        self.assertIn("leakage", e["L"]["reason"])

    def test_nan_scores_excluded_not_zero(self):
        _b, ev, data, sc = setup()
        s = list(sc("A")["ev"])
        s[0] = float("nan")
        e = P.eligibility({"A": s}, data, B=50)
        self.assertIsNotNone(e["A"]["auroc"])


class Duplicates(unittest.TestCase):
    def test_exact_multiple_is_duplicate_of_earlier(self):
        _b, ev, data, sc = setup()
        ev_ = {"A": sc("A")["ev"], "D": sc("D")["ev"], "B": sc("B")["ev"]}
        d = P.duplicates(ev_, ["A", "D", "B"])
        self.assertEqual(list(d), ["D"])
        self.assertEqual(d["D"]["of"], "A")
        self.assertAlmostEqual(d["D"]["constant"], 3.0)

    def test_order_decides_which_is_kept(self):
        _b, ev, data, sc = setup()
        ev_ = {"A": sc("A")["ev"], "D": sc("D")["ev"]}
        self.assertEqual(list(P.duplicates(ev_, ["D", "A"])), ["A"])

    def test_near_copy_is_not_exact_duplicate(self):
        _b, ev, data, sc = setup()
        self.assertEqual(P.duplicates({"A": sc("A")["ev"], "C": sc("C")["ev"]}, ["A", "C"]), {})


class Flags(unittest.TestCase):
    def test_strictly_above(self):
        f = P.flags([1.0, 2.0, 3.0, float("nan")], 2.0)
        self.assertEqual(list(f), [False, False, True, False])

    def test_none_threshold_no_alert(self):
        self.assertFalse(P.flags([1.0, 2.0], None).any())

    def test_data_fields(self):
        _b, ev, data, sc = setup()
        self.assertEqual(len(data.benign) + len(data.attack), len(ev))
        self.assertEqual(len(data.runs), 12)
        self.assertEqual(data.cal_span, len(data.cal) * 15.0)


class PairAnalysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.ev, cls.data, cls.sc = setup(n_base=3000, ben_blocks=120, ben_len=50, attack_runs=40)
        cls.scf = staticmethod(cls.sc)
        cls.cal = {k: cls.scf(k)["cal"] for k in "ABC"}
        cls.evs = {k: cls.scf(k)["ev"] for k in "ABC"}

    def test_independent_pair(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=100)
        self.assertEqual(p["label"], V.INDEPENDENT)
        self.assertEqual(p["co_alert"]["20.0"]["status"], "UNDEFINED_LOW_EXPECTED")     # nothing alerts at 20/day here: undefined, not 0 and not 1
        self.assertIsNone(p["co_alert"]["20.0"]["ratio"])
        self.assertEqual(p["co_alert"]["200.0"]["status"], "OK")

    def test_dependent_pair(self):
        p = P.pair_analysis("A", "C", self.data, self.cal, self.evs, B=100)
        self.assertEqual(p["label"], V.DEPENDENT)
        self.assertGreater(p["rho"]["ci"][0], V.RHO_DEPENDENT)

    def test_rho_uses_benign_windows_only(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=50)
        self.assertEqual(p["benign_windows"], len(self.data.benign))
        self.assertEqual(p["rho"]["n"], len(self.data.benign))       # attack windows never enter the correlation

    def test_attack_agreement_counts(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=50)
        for n, a in p["attack_agreement"].items():
            self.assertEqual(a["runs"], 40)
            self.assertEqual(a["either"], a["detected_a"] + a["detected_b"] - a["both"])

    def test_all_pairs_count(self):
        self.assertEqual(len(P.all_pairs(["A", "B", "C"], self.data, self.cal, self.evs, B=30)), 3)

    def test_few_benign_blocks_give_inconclusive_not_forced(self):
        _b, ev, data, sc = setup(n_base=3000, ben_blocks=3, ben_len=200, attack_runs=10)
        cal = {k: sc(k)["cal"] for k in "AB"}
        e = {k: sc(k)["ev"] for k in "AB"}
        p = P.pair_analysis("A", "B", data, cal, e, B=100)
        self.assertEqual(p["label"], V.INCONCLUSIVE)

    def test_constant_scorer_pair_inconclusive(self):
        cal = {"A": self.scf("A")["cal"], "K": self.scf("K")["cal"]}
        e = {"A": self.scf("A")["ev"], "K": self.scf("K")["ev"]}
        p = P.pair_analysis("A", "K", self.data, cal, e, B=30)
        self.assertEqual(p["rho"]["status"], "UNDEFINED")
        self.assertEqual(p["label"], V.INCONCLUSIVE)


class Fusion(unittest.TestCase):
    def test_ecdf(self):
        f = FU.ecdf([1.0, 2.0, 3.0, 4.0])
        self.assertEqual(f(0.5), 0.0)
        self.assertEqual(f(3.0), 0.5)
        self.assertEqual(f(99.0), 1.0)
        self.assertTrue(math.isnan(f(float("nan"))))

    def test_neighbourhood_only_consecutive_windows(self):
        out = FU.neighbourhood_max([1.0, 5.0, 2.0, 9.0], [0.0, 15.0, 30.0, 300.0])
        self.assertEqual(out, [5.0, 5.0, 5.0, 9.0])      # the window at 300 s is not a neighbour of the window at 30 s

    def test_neighbourhood_unsorted_input(self):
        out = FU.neighbourhood_max([9.0, 1.0], [15.0, 0.0])
        self.assertEqual(out, [9.0, 9.0])

    def test_combined_is_min_not_sum(self):
        cal = [1.0, 2.0, 3.0, 4.0]
        ws = [0.0, 100.0, 200.0, 300.0]
        c_cal, c_ev = FU.combined(cal, cal, [4.0, 4.0], [0.0, 4.0], [0.0, 1000.0], ws)
        self.assertEqual(c_ev[0], 0.0)     # one scorer low -> combination low
        self.assertEqual(c_ev[1], 0.75)

    def test_operating_point(self):
        rows = {"20.0": {"incidents_per_day": 5.0, "runs_detected": 9}, "50.0": {"incidents_per_day": 1.0, "runs_detected": 3}, "100.0": {"incidents_per_day": 2.0, "runs_detected": 4},
                "200.0": None}
        self.assertEqual(FU.operating_point(rows)[0], "100.0")
        self.assertIsNone(FU.operating_point({"20.0": {"incidents_per_day": 3.0, "runs_detected": 1}}))

    def test_gate_reports_all_criteria_and_fails_without_operating_point(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {k: sc(k)["cal"] for k in "AB"}
        e = {k: sc(k)["ev"] for k in "AB"}
        g = FU.gate("A", "A", "B", data, cal, e, B=60)
        self.assertEqual(set(g["criteria"]), {"gain_at_least", "gain_interval_above_zero", "combination_has_operating_point_within_queue_budget", "recall_not_below_single",
                                              "no_family_regression"})
        self.assertFalse(g["passes"])      # dev benign incidents/day far above the review-queue budget: no operating point
        self.assertFalse(g["criteria"]["combination_has_operating_point_within_queue_budget"])

    def test_gate_passes_when_all_criteria_hold(self):
        # constructed: a single scorer with no D-C operating point, a combination that separates perfectly and has an operating point
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": sc("A")["cal"], "B": sc("B")["cal"], "S": sc("S")["cal"]}
        e = {"A": sc("A")["ev"], "B": sc("B")["ev"], "S": sc("S")["ev"]}
        ws = [w["ws"] for w in ev]
        calc = [2 * i / len(cal["A"]) for i in range(len(cal["A"]))]       # a calibration ECDF that exactly covers [0, 2]
        # hand-made combination inputs: attack windows score far above every benign window, benign never above the calibration maximum
        hi = [100.0 if w["label"] == "malicious" else 0.0 for w in ev]
        e["A"], e["B"] = hi, hi
        cal["A"] = cal["B"] = [0.0] * len(cal["A"])
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertTrue(g["criteria"]["combination_has_operating_point_within_queue_budget"])
        self.assertTrue(g["criteria"]["recall_not_below_single"])
        self.assertTrue(g["criteria"]["gain_at_least"])
        self.assertTrue(g["criteria"]["gain_interval_above_zero"])
        self.assertTrue(g["passes"])

    def test_gate_equal_recall_and_equal_families_pass_the_recall_and_family_criteria(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": [0.0] * len(data.cal), "B": [0.0] * len(data.cal), "S": [0.0] * len(data.cal)}
        hi = [100.0 if w["label"] == "malicious" else 0.0 for w in ev]
        g = FU.gate("S", "A", "B", data, cal, {"A": hi, "B": hi, "S": hi}, B=60)
        self.assertEqual(g["single_operating_point"]["runs_detected"], g["combined_operating_point"]["runs_detected"])
        self.assertTrue(g["criteria"]["recall_not_below_single"])       # equal is enough
        self.assertTrue(g["criteria"]["no_family_regression"])          # equal per family is enough

    def test_gate_minimum_gain_constant_is_used(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": [0.0] * len(data.cal), "B": [0.0] * len(data.cal), "S": sc("S")["cal"]}
        hi = [100.0 if w["label"] == "malicious" else 0.0 for w in ev]
        with mock.patch.object(V, "MIN_GAIN", 2.0):
            g = FU.gate("S", "A", "B", data, cal, {"A": hi, "B": hi, "S": sc("S")["ev"]}, B=60)
        self.assertFalse(g["criteria"]["gain_at_least"])
        self.assertFalse(g["passes"])

    def test_gate_needs_the_interval_above_zero(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": [0.0] * len(data.cal), "B": [0.0] * len(data.cal), "S": sc("S")["cal"]}
        hi = [100.0 if w["label"] == "malicious" else 0.0 for w in ev]
        fake = {"point": 0.5, "ci": [-0.1, 0.9], "a1": 1.0, "a2": 0.5, "usable": 60}
        with mock.patch.object(FU.S, "paired_auroc_diff", return_value=fake):
            g = FU.gate("S", "A", "B", data, cal, {"A": hi, "B": hi, "S": sc("S")["ev"]}, B=60)
        self.assertTrue(g["criteria"]["gain_at_least"])
        self.assertFalse(g["criteria"]["gain_interval_above_zero"])
        self.assertFalse(g["passes"])

    def test_gate_family_regression_fails(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": [0.0] * len(data.cal), "B": [0.0] * len(data.cal), "S": sc("S")["cal"]}
        hi = [100.0 if (w["label"] == "malicious" and w["behaviour"] == "beh0") else 0.0 for w in ev]      # combination misses family beh1 entirely
        s = [100.0 if (w["label"] == "malicious") else 0.0 for w in ev]                                    # the single scorer detects both families, with zero benign alerts
        cal["S"] = [0.0] * len(data.cal)
        g = FU.gate("S", "A", "B", data, cal, {"A": hi, "B": hi, "S": s}, B=60)
        self.assertFalse(g["criteria"]["no_family_regression"])
        self.assertFalse(g["passes"])


class Features(unittest.TestCase):
    def test_study(self):
        _b, ev, data, sc = setup(n_base=600, ben_blocks=30, ben_len=30, attack_runs=20)
        from model_pipeline.gie import research_cache as RC
        names = list(RC._v1_module().BEHAVIORAL_FEATURES)
        r = FS.study(ev, names, B=60)
        rel = {(x["a"], x["b"]): x["b_equals_a_times"] for x in r["exact_multiples"]}
        self.assertAlmostEqual(rel[(names[0], names[1])], 3.0)
        self.assertIn(names[3], r["benign"]["constant_features"])
        flagged = {(x["a"], x["b"]) for x in r["benign"]["pairs_flagged_dependent"]}
        self.assertIn((names[0], names[1]), flagged)
        self.assertNotIn((names[0], names[2]), flagged)
        self.assertEqual(r["benign"]["entity_windows"], 30 * 30)

    def test_constant_features_never_correlated(self):
        _b, ev, data, sc = setup()
        from model_pipeline.gie import research_cache as RC
        names = list(RC._v1_module().BEHAVIORAL_FEATURES)
        r = FS.study(ev, names, B=30)
        for x in r["benign"]["pairs_flagged_dependent"]:
            self.assertNotEqual(x["a"], names[3])
            self.assertNotEqual(x["b"], names[3])


class GateRecall(unittest.TestCase):
    def test_lower_recall_fails_the_gate_even_when_everything_else_passes(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": sc("A")["cal"], "B": sc("B")["cal"], "S": sc("S")["cal"]}
        evs = {"A": sc("A")["ev"], "B": sc("B")["ev"], "S": sc("S")["ev"]}
        ok_gain = {"point": 0.5, "ci": [0.2, 0.8], "a1": 1.0, "a2": 0.5, "usable": 60}
        row = lambda k: {"threshold": 0.0, "runs_detected": k, "runs": 30, "incidents_per_day": 0.1, "by_behaviour_detected": {}}
        seq = iter([{"20": row(3)}, {"20": row(9)}])       # combination first, then single
        with mock.patch.object(FU.S, "paired_auroc_diff", return_value=ok_gain), mock.patch.object(FU, "budget_row", side_effect=lambda *a, **k: next(seq)):
            g = FU.gate("S", "A", "B", data, cal, evs, B=20)
        self.assertFalse(g["criteria"]["recall_not_below_single"])
        self.assertFalse(g["passes"])


if __name__ == "__main__":
    unittest.main()
