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

    def test_neighbourhood_never_crosses_runs_adjacent_timestamps(self):
        # run A is quiet, run B has a spike 15 s away: the spike must not reach run A
        u = [0.1, 0.1, 0.9, 0.9]
        ws = [0.0, 30.0, 15.0, 45.0]
        runs = ["A", "A", "B", "B"]
        self.assertEqual(FU.neighbourhood_max(u, ws, runs), [0.1, 0.1, 0.9, 0.9])
        self.assertEqual(FU.neighbourhood_max(u, ws), [0.9, 0.9, 0.9, 0.9])       # without run ids every window is one run (old behaviour)

    def test_neighbourhood_never_crosses_runs_identical_timestamps(self):
        u = [0.2, 0.8, 0.3, 0.7]
        ws = [0.0, 0.0, 15.0, 15.0]
        runs = ["A", "B", "A", "B"]
        self.assertEqual(FU.neighbourhood_max(u, ws, runs), [0.3, 0.8, 0.3, 0.8])

    def test_neighbourhood_within_a_run_is_unchanged_and_order_independent(self):
        u = [1.0, 5.0, 2.0, 9.0]
        ws = [0.0, 15.0, 30.0, 300.0]
        want = FU.neighbourhood_max(u, ws)
        self.assertEqual(FU.neighbourhood_max(u, ws, ["r"] * 4), want)
        idx = [3, 1, 0, 2]
        got = FU.neighbourhood_max([u[i] for i in idx], [ws[i] for i in idx], ["r"] * 4)
        self.assertEqual(got, [want[i] for i in idx])
        self.assertEqual(want, [5.0, 5.0, 5.0, 9.0])

    def test_neighbourhood_run_id_types_and_length_check(self):
        self.assertEqual(FU.neighbourhood_max([1.0, 2.0], [0.0, 15.0], [1, "1"]), [2.0, 2.0])      # ids compare as text
        with self.assertRaises(ValueError):
            FU.neighbourhood_max([1.0, 2.0], [0.0, 15.0], ["a"])

    def test_one_run_cannot_change_another_runs_combined_score(self):
        cal = [float(i) for i in range(20)]
        cw = [300.0 * i for i in range(20)]
        cr = ["c%d" % i for i in range(20)]
        ev_a = [0.0, 0.0]
        ws = [0.0, 15.0]
        _, c_alone = FU.combined(cal, cal, ev_a, ev_a, ws, cw, ["A", "A"], cr)
        # the same run A next to a loud run B at overlapping timestamps
        a = ev_a + [19.0, 19.0]
        _, c_mixed = FU.combined(cal, cal, a, a, ws + [0.0, 15.0], cw, ["A", "A", "B", "B"], cr)
        self.assertEqual(c_mixed[:2], c_alone)
        self.assertGreater(c_mixed[2], c_mixed[0])
        # and the other way round: B's score does not change when A is removed
        _, c_b = FU.combined(cal, cal, [19.0, 19.0], [19.0, 19.0], [0.0, 15.0], cw, ["B", "B"], cr)
        self.assertEqual(c_mixed[2:], c_b)

    def test_calibration_path_never_crosses_runs(self):
        cal = [0.0, 0.0, 9.0, 9.0]
        cw = [0.0, 15.0, 0.0, 15.0]
        cr = ["a", "a", "b", "b"]
        c_cal, _ = FU.combined(cal, cal, [0.0], [0.0], [0.0], cw, ["x"], cr)
        self.assertEqual(c_cal[0], c_cal[1])
        self.assertLess(c_cal[0], c_cal[2])                  # run a's calibration windows are not lifted by run b
        c_cal2, _ = FU.combined(cal, cal, [0.0], [0.0], [0.0], cw, ["x"], None)
        self.assertEqual(len(set(c_cal2)), 1)                # without run ids they would all merge (the bug this guards against)

    def test_gate_passes_real_run_ids_to_both_paths(self):
        ev, data, cal, e = self.gate_inputs()
        seen = {}
        real = FU.combined

        def spy(*a, **k):
            seen["args"] = a
            return real(*a, **k)
        with mock.patch.object(FU, "combined", spy):
            FU.gate("S", "A", "B", data, cal, e, B=40)
        self.assertEqual(list(seen["args"][6]), [w.get("run_id") for w in data.ev])
        self.assertEqual(list(seen["args"][7]), [w.get("run_id") for w in data.cal])

    def test_combined_is_min_not_sum(self):
        cal = [1.0, 2.0, 3.0, 4.0]
        ws = [0.0, 100.0, 200.0, 300.0]
        c_cal, c_ev = FU.combined(cal, cal, [4.0, 4.0], [0.0, 4.0], [0.0, 1000.0], ws)
        self.assertEqual(c_ev[0], 0.0)     # one scorer low -> combination low
        self.assertEqual(c_ev[1], 0.75)

    @staticmethod
    def fake_data(cal_scores_n=40):
        ws = [300.0 * i for i in range(cal_scores_n)]                # far apart: no two flagged windows merge into one incident
        return mock.Mock(cal=[{"ws": w} for w in ws], cal_span=600.0)     # nominal span: one incident = 144 per day

    def test_threshold_for_rate_is_most_permissive_within_the_limit(self):
        d = self.fake_data(40)
        cal = [0.0] * 40
        cal[5], cal[20] = 0.9, 0.5                   # two separate incidents when both exceed the threshold
        thr, rate, ok = FU.threshold_for_rate(cal, d, 150.0)
        self.assertEqual(thr, 0.5)                   # only the 0.9 window alerts: one incident = 144/day <= 150
        self.assertAlmostEqual(rate, 144.0)
        self.assertTrue(ok)
        thr, rate, ok = FU.threshold_for_rate(cal, d, 300.0)
        self.assertEqual(thr, 0.0)                   # both incidents fit: more permissive
        self.assertAlmostEqual(rate, 288.0)

    def test_threshold_for_rate_unresolvable_limit_raises_no_calibration_incident(self):
        d = self.fake_data(40)
        cal = [float(i) for i in range(40)]
        thr, rate, ok = FU.threshold_for_rate(cal, d, 2.0)     # below one incident per calibration span (144/day)
        self.assertFalse(ok)
        self.assertEqual(rate, 0.0)
        self.assertEqual(thr, 39.0)                  # nothing is strictly above the maximum

    def test_a_limit_exactly_reached_is_allowed_and_resolvable(self):
        d = self.fake_data(40)
        cal = [0.0] * 40
        cal[5], cal[20] = 0.9, 0.5
        thr, rate, ok = FU.threshold_for_rate(cal, d, 144.0)      # exactly one incident per calibration span
        self.assertEqual((thr, rate, ok), (0.5, 144.0, True))
        thr, rate, ok = FU.threshold_for_rate(cal, d, 143.9)      # just below one incident: not resolvable, and the 0.9 window may not alert
        self.assertFalse(ok)
        self.assertEqual((thr, rate), (0.9, 0.0))

    def test_threshold_for_rate_boundary_and_ties(self):
        d = self.fake_data(40)
        cal = [1.0] * 40
        thr, rate, _ = FU.threshold_for_rate(cal, d, 1e9)
        self.assertLess(thr, 1.0)                    # everything may alert
        thr, rate, _ = FU.threshold_for_rate(cal, d, 144.0)
        self.assertEqual(thr, 1.0)                   # all windows tie: they all alert together or none does; 40 incidents exceed the limit, so none
        self.assertEqual(rate, 0.0)
        self.assertEqual(FU.threshold_for_rate([], d, 1.0)[0], None)

    def test_realized_rate_threshold_is_eval_side_and_most_permissive(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        s = [0.0] * len(ev)
        ben = [i for i, w in enumerate(ev) if w["label"] == "benign"]
        s[ben[5]] = 0.9
        s[ben[400]] = 0.5
        for i, w in enumerate(ev):
            if w["label"] == "malicious":
                s[i] = 0.3
        one = 86400.0 / data.ben_span
        self.assertEqual(FU.threshold_for_realized_rate(s, data, one), 0.5)          # one incident allowed
        self.assertEqual(FU.threshold_for_realized_rate(s, data, 2 * one), 0.0)      # two allowed: the lowest benign score is the most permissive candidate
        self.assertEqual(FU.threshold_for_realized_rate(s, data, 0.0), 0.9)
        self.assertEqual(FU.threshold_for_realized_rate(s, data, 1e9), -1.0)         # everything may alert

    def gate_inputs(self, single_attack=100.0, single_benign_spike=None, comb_benign_spike=False, comb_families=None):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        cal = {"A": [0.0] * len(data.cal), "B": [0.0] * len(data.cal), "S": [0.0] * len(data.cal)}
        hi = [100.0 if (w["label"] == "malicious" and (comb_families is None or w["behaviour"] in comb_families)) else 0.0 for w in ev]
        if comb_benign_spike:
            i = next(k for k, w in enumerate(ev) if w["label"] == "benign")
            hi[i] = 100.0
        s = [(single_attack if (w["label"] == "malicious" and k % 2 == 0) else 0.0) for k, w in enumerate(ev)]      # every second attack window is missed: AUROC below the combination's
        if single_benign_spike is not None:
            ben = [k for k, w in enumerate(ev) if w["label"] == "benign"]
            for k in ben[::300]:
                s[k] = single_benign_spike
        return ev, data, cal, {"A": hi, "B": hi, "S": s}

    def test_fast_incident_count_equals_family_eval_incidents(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        rng = np.random.default_rng(5)
        s = list(rng.random(len(ev)))
        for thr in (0.5, 0.8, 0.95, -1.0):
            got = FU.point(s, thr, data)["incidents_per_day"]
            fl = [x > thr for x in s]
            want = F.incidents([(ev[i]["run_id"], ev[i]["ws"]) for i in data.benign if fl[i]]) * 86400.0 / data.ben_span
            self.assertAlmostEqual(got, want)

    def test_gate_reports_matched_levels_and_all_criteria(self):
        ev, data, cal, e = self.gate_inputs()
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertEqual(set(g["levels"]), {"page_grade", "review_queue"})
        self.assertEqual(g["levels"]["page_grade"]["limit"], V.PAGE_BUDGET)
        self.assertEqual(g["levels"]["review_queue"]["limit"], V.QUEUE_BUDGET)
        want = {"gain_at_least", "gain_interval_above_zero"}
        for lv in ("page_grade", "review_queue"):
            want |= {"%s_combination_within_limit" % lv, "%s_recall_not_below_single_calibration_matched" % lv, "%s_no_family_regression_calibration_matched" % lv}
        self.assertEqual(set(g["criteria"]), want)

    def test_gate_passes_when_all_criteria_hold_at_both_levels(self):
        ev, data, cal, e = self.gate_inputs()
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertTrue(all(g["criteria"].values()), g["criteria"])
        self.assertTrue(g["passes"])

    def test_gate_page_grade_limit_is_enforced(self):
        ev, data, cal, e = self.gate_inputs(comb_benign_spike=True)
        one = 86400.0 / data.ben_span
        with mock.patch.object(V, "PAGE_BUDGET", one / 2), mock.patch.object(V, "QUEUE_BUDGET", one * 2):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertFalse(g["criteria"]["page_grade_combination_within_limit"])
        self.assertTrue(g["criteria"]["review_queue_combination_within_limit"])
        self.assertFalse(g["passes"])                      # one benign incident: inside the queue limit, outside the page-grade limit: the gate still fails

    def test_gate_accepts_a_combination_exactly_at_the_limit(self):
        ev, data, cal, e = self.gate_inputs(comb_benign_spike=True)
        one = 86400.0 / data.ben_span
        with mock.patch.object(V, "PAGE_BUDGET", one * 10), mock.patch.object(V, "QUEUE_BUDGET", one * 20):
            g0 = FU.gate("S", "A", "B", data, cal, e, B=60)
        got = g0["levels"]["page_grade"]["combination"]["at_calibration_limit"]["incidents_per_day"]
        self.assertAlmostEqual(got, one)
        with mock.patch.object(V, "PAGE_BUDGET", got), mock.patch.object(V, "QUEUE_BUDGET", got * 2):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertTrue(g["criteria"]["page_grade_combination_within_limit"])         # exactly at the limit is within it
        with mock.patch.object(V, "PAGE_BUDGET", got * 0.99), mock.patch.object(V, "QUEUE_BUDGET", got * 2):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertFalse(g["criteria"]["page_grade_combination_within_limit"])

    def test_gate_queue_limit_is_enforced(self):
        ev, data, cal, e = self.gate_inputs(comb_benign_spike=True)
        one = 86400.0 / data.ben_span
        with mock.patch.object(V, "PAGE_BUDGET", one / 4), mock.patch.object(V, "QUEUE_BUDGET", one / 2):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertFalse(g["criteria"]["review_queue_combination_within_limit"])
        self.assertFalse(g["passes"])

    def test_gate_matching_differs_when_operating_points_differ(self):
        # the single scorer ranks benign spikes above its attack windows: at the calibration threshold it catches every run but raises benign incidents;
        # matched to the combination's zero benign incidents it catches none. The combination (20 of 30 runs... one family) must beat the matched one only.
        ev, data, cal, e = self.gate_inputs(single_attack=0.3, single_benign_spike=0.9, comb_families={"beh0"})
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        lv = g["levels"]["review_queue"]
        self.assertEqual(lv["single"]["at_calibration_limit"]["runs_detected"], len(data.runs))
        self.assertGreater(lv["single"]["at_calibration_limit"]["incidents_per_day"], 0.0)
        self.assertEqual(lv["single"]["at_combination_realized_rate"]["runs_detected"], 0)
        self.assertLessEqual(lv["single"]["at_combination_realized_rate"]["incidents_per_day"], lv["combination"]["at_calibration_limit"]["incidents_per_day"])
        self.assertFalse(g["criteria"]["review_queue_recall_not_below_single_calibration_matched"])
        self.assertTrue(g["sensitivity_eval_matched"]["review_queue"]["recall_not_below"])      # descriptive only
        self.assertFalse(g["passes"])                      # the calibration-matched comparison decides

    def test_primary_gate_is_calibration_only_and_sensitivity_is_descriptive(self):
        ev, data, cal, e = self.gate_inputs(single_attack=0.3, single_benign_spike=0.9, comb_families={"beh0"})
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        with mock.patch.object(FU, "threshold_for_realized_rate", side_effect=AssertionError("evaluation-side matching used by the primary gate")):
            with self.assertRaises(AssertionError):
                FU.gate("S", "A", "B", data, cal, e, B=60)          # it is still computed, for the sensitivity block only
        # the primary result is unchanged when the evaluation-side threshold is replaced by an arbitrary one
        with mock.patch.object(FU, "threshold_for_realized_rate", return_value=-1.0):
            g2 = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertEqual(g["criteria"], g2["criteria"])
        self.assertEqual(g["passes"], g2["passes"])
        for lv in ("page_grade", "review_queue"):
            self.assertFalse(any("realized" in k for k in g["criteria"]))
            self.assertIn("DESCRIPTIVE", g["sensitivity_eval_matched"][lv]["note"])
        self.assertNotEqual(g["sensitivity_eval_matched"]["review_queue"]["single_at_combination_realized_rate"],
                            g2["sensitivity_eval_matched"]["review_queue"]["single_at_combination_realized_rate"])

    def test_a_failing_descriptive_sensitivity_does_not_fail_the_primary_gate(self):
        ev, data, cal, e = self.gate_inputs(single_attack=5.0, comb_families={"beh0"})
        cal["S"] = [10.0 if i % 3 == 0 else 0.0 for i in range(len(data.cal))]       # the single's calibration threshold ends above everything it scores
        j, s = 0, [0.0] * len(ev)
        for k, w in enumerate(ev):
            if w["label"] == "malicious":
                s[k] = 5.0 if j % 4 == 0 else 0.0
                j += 1
        e["S"] = s
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        for lv in ("page_grade", "review_queue"):
            self.assertFalse(g["sensitivity_eval_matched"][lv]["recall_not_below"])       # tuned on evaluation windows the single would detect more runs
            self.assertFalse(g["sensitivity_eval_matched"][lv]["no_family_regression"])
        self.assertTrue(all(g["criteria"].values()), g["criteria"])
        self.assertTrue(g["passes"])                                                      # ... but the primary, calibration-only gate decides

    def test_calibration_incidents_never_merge_across_runs(self):
        # two runs whose flagged windows are 15 s apart in time: distinct runs, so two incidents; one run: one incident
        ws = [0.0, 15.0, 30.0, 45.0]
        two = mock.Mock(cal=[{"ws": w, "run_id": r} for w, r in zip(ws, ("r1", "r2", "r1", "r2"))], cal_span=600.0)
        one = mock.Mock(cal=[{"ws": w, "run_id": "r1"} for w in ws], cal_span=600.0)
        s = [1.0, 1.0, 1.0, 1.0]
        self.assertAlmostEqual(FU._cal_rate(s, one, 0.5, 600.0), 1 * 86400.0 / 600.0)
        self.assertAlmostEqual(FU._cal_rate(s, two, 0.5, 600.0), 2 * 86400.0 / 600.0)
        self.assertEqual(FU.threshold_for_rate(s, two, 144.0)[0], 1.0)       # two incidents exceed one per span: nothing may alert
        self.assertLess(FU.threshold_for_rate(s, one, 144.0)[0], 1.0)        # one run, one incident: within the limit, so everything may alert

    def test_calibration_counting_matches_family_eval_incidents_on_real_structure(self):
        _b, ev, data, sc = setup(n_base=1200, ben_blocks=60, attack_runs=30)
        rng = np.random.default_rng(11)
        s = list(rng.random(len(data.cal)))
        for thr in (0.3, 0.7, 0.95):
            got = FU._cal_rate(s, data, thr, data.cal_span)
            want = F.incidents([(str(w.get("run_id")), w["ws"]) for w, x in zip(data.cal, s) if x > thr]) * 86400.0 / data.cal_span
            self.assertAlmostEqual(got, want)

    def test_a_calibration_window_cache_is_per_data_object(self):
        d1 = mock.Mock(cal=[{"ws": 0.0, "run_id": "a"}], cal_span=600.0)
        d2 = mock.Mock(cal=[{"ws": 0.0, "run_id": "a"}, {"ws": 10.0, "run_id": "b"}], cal_span=600.0)
        self.assertAlmostEqual(FU._cal_rate([1.0], d1, 0.0, 600.0), 144.0)
        self.assertAlmostEqual(FU._cal_rate([1.0, 1.0], d2, 0.0, 600.0), 288.0)

    def test_gate_single_without_threshold_counts_as_zero_runs(self):
        ev, data, cal, e = self.gate_inputs()
        with mock.patch.object(FU, "threshold_for_rate", side_effect=lambda c, d, l, _r=FU.threshold_for_rate: (None, None, True) if c is cal["S"] else _r(c, d, l)):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertTrue(g["criteria"]["review_queue_recall_not_below_single_calibration_matched"])

    def test_gate_equal_recall_and_equal_families_pass(self):
        ev, data, cal, e = self.gate_inputs()
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        lv = g["levels"]["review_queue"]
        self.assertEqual(lv["single"]["at_calibration_limit"]["runs_detected"], lv["combination"]["at_calibration_limit"]["runs_detected"])
        self.assertTrue(g["criteria"]["review_queue_recall_not_below_single_calibration_matched"])
        self.assertTrue(g["criteria"]["review_queue_no_family_regression_calibration_matched"])

    def test_gate_minimum_gain_constant_is_used(self):
        ev, data, cal, e = self.gate_inputs()
        with mock.patch.object(V, "MIN_GAIN", 2.0):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertFalse(g["criteria"]["gain_at_least"])
        self.assertFalse(g["passes"])

    def test_gate_needs_the_interval_above_zero(self):
        ev, data, cal, e = self.gate_inputs()
        fake = {"point": 0.5, "ci": [-0.1, 0.9], "a1": 1.0, "a2": 0.5, "usable": 60}
        with mock.patch.object(FU.S, "paired_auroc_diff", return_value=fake):
            g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertTrue(g["criteria"]["gain_at_least"])
        self.assertFalse(g["criteria"]["gain_interval_above_zero"])
        self.assertFalse(g["passes"])

    def test_gate_family_regression_fails(self):
        ev, data, cal, e = self.gate_inputs(comb_families={"beh0"})
        g = FU.gate("S", "A", "B", data, cal, e, B=60)
        self.assertFalse(g["criteria"]["review_queue_no_family_regression_calibration_matched"])
        self.assertFalse(g["criteria"]["review_queue_recall_not_below_single_calibration_matched"])
        self.assertFalse(g["passes"])


class Features(unittest.TestCase):
    def test_study_v1(self):
        _b, ev, data, sc = setup(n_base=600, ben_blocks=30, ben_len=30, attack_runs=20)
        from model_pipeline.gie import research_cache as RC
        names = list(RC._v1_module().BEHAVIORAL_FEATURES)
        r = FS.study(ev, names, B=60)
        b = r["v1_entity"]["benign"]
        rel = {(x["a"], x["b"]): x for x in b["relations"]}
        self.assertAlmostEqual(rel[(names[0], names[1])]["b_equals_a_times"], 3.0)
        self.assertTrue(rel[(names[0], names[1])]["exact"])
        self.assertIn(names[3], b["constant_features"])
        self.assertEqual(b["features"][names[3]]["class"], FS.CONST_ZERO)
        self.assertIn("UNKNOWN", b["features"][names[3]]["zero_is_genuine"])       # v1 has no observed marker
        flagged = {(x["a"], x["b"]) for x in b["pairs_flagged_dependent"]}
        self.assertIn((names[0], names[1]), flagged)
        self.assertNotIn((names[0], names[2]), flagged)
        self.assertEqual(b["rows"], 30 * 30)
        self.assertEqual(r["benign"], b)

    def test_constant_features_never_correlated(self):
        _b, ev, data, sc = setup()
        from model_pipeline.gie import research_cache as RC
        names = list(RC._v1_module().BEHAVIORAL_FEATURES)
        r = FS.study(ev, names, B=30)
        for x in r["benign"]["pairs_flagged_dependent"]:
            self.assertNotEqual(x["a"], names[3])
            self.assertNotEqual(x["b"], names[3])

    @staticmethod
    def v5_windows(n=240, blocks=24):
        """SYNTHETIC v5 host vectors with masks: f0 variable, f1 = 2*f0 exactly, f2 never observed (value 0), f3 observed in half the windows (equals f0 there), f4 observed and
        zero everywhere (genuine zero), f5 observed constant 7, f6 independent noise."""
        rng = np.random.default_rng(3)
        out = []
        for i in range(n):
            f0 = float(rng.integers(1, 50))
            obs3 = (i % 2 == 0)
            x = [f0, 2 * f0, 0.0, f0 if obs3 else 0.0, 0.0, 7.0, float(rng.normal())]
            m = [True, True, False, obs3, True, True, True]
            out.append({"label": "benign", "run_id": "b", "p_start": float(i // (n // blocks)), "v1": {"e": [0.0] * 17}, "v5_host": {"x": x, "m": m}})
        return out

    def test_v5_distinguishes_unavailable_partial_constant_and_genuine_zero(self):
        ev = self.v5_windows()
        names = ["f%d" % i for i in range(7)]
        r = FS.study(ev, ["v%d" % i for i in range(17)], B=60, v5_names=names)["v5_host"]["benign"]
        f = r["features"]
        self.assertEqual(f["f2"]["class"], FS.UNAVAILABLE)
        self.assertEqual(f["f2"]["observed"], 0)
        self.assertEqual(f["f3"]["class"], FS.PARTIAL)
        self.assertAlmostEqual(f["f3"]["observed_share"], 0.5)
        self.assertEqual(f["f4"]["class"], FS.CONST_ZERO)
        self.assertIn("observed", f["f4"]["zero_is_genuine"])
        self.assertEqual(f["f5"]["class"], FS.CONST_NONZERO)
        self.assertEqual(f["f0"]["class"], FS.VARIABLE)
        self.assertEqual(r["unavailable_features"], ["f2"])
        self.assertEqual(r["partially_observed_features"], ["f3"])
        self.assertEqual(r["rows_with_any_missing"], 240)          # f2 is missing in every window

    def test_unobserved_is_never_read_as_zero_and_excluded_windows_are_counted(self):
        ev = self.v5_windows()
        names = ["f%d" % i for i in range(7)]
        r = FS.study(ev, ["v%d" % i for i in range(17)], B=60, v5_names=names)["v5_host"]["benign"]
        flagged = {(x["a"], x["b"]): x for x in r["pairs_flagged_dependent"]}
        self.assertIn(("f0", "f3"), flagged)                        # equal wherever observed; treating the unobserved half as 0 would break this
        self.assertEqual(flagged[("f0", "f3")]["n_complete"], 120)
        self.assertEqual(flagged[("f0", "f3")]["windows_excluded_missing"], 120)
        self.assertAlmostEqual(flagged[("f0", "f3")]["rho"], 1.0, places=6)
        self.assertNotIn(("f0", "f6"), flagged)
        for x in r["pairs_flagged_dependent"]:
            self.assertNotIn("f2", (x["a"], x["b"]))                # unavailable never correlated
            self.assertNotIn("f4", (x["a"], x["b"]))                # constant never correlated
            self.assertNotIn("f5", (x["a"], x["b"]))

    def test_missing_treated_as_zero_would_differ(self):
        ev = self.v5_windows()
        X, g = FS.matrix_v5(ev, 0)
        self.assertTrue(np.isnan(X[1, 3]) and X[0, 3] == X[0, 0])   # unobserved cell is NaN
        zero_filled = np.nan_to_num(X)
        from model_pipeline.gie.m42 import stats as S
        self.assertLess(S.spearman(zero_filled[:, 0], zero_filled[:, 3]), 0.999)   # what a silent zero fill would have produced

    def test_low_support_pairs_are_counted_not_silently_dropped(self):
        ev = self.v5_windows(n=240)
        for w in ev:
            w["v5_host"]["m"][3] = (w["p_start"] == 0.0)            # observed in only a few windows
        r = FS.study(ev, ["v%d" % i for i in range(17)], B=40, v5_names=["f%d" % i for i in range(7)])["v5_host"]["benign"]
        self.assertGreater(r["pairs_skipped_low_support"], 0)

    def test_genuinely_zero_feature_is_not_unavailable(self):
        ev = self.v5_windows()
        r = FS.study(ev, ["v%d" % i for i in range(17)], B=30, v5_names=["f%d" % i for i in range(7)])["v5_host"]["benign"]
        self.assertNotIn("f4", r["unavailable_features"])
        self.assertIn("f4", r["constant_zero_features"])

    def test_relation_evidence_exact_with_blocks_and_interval(self):
        rng = np.random.default_rng(1)
        a = rng.integers(0, 5, 400).astype(float)
        g = [(("r", i // 20)) for i in range(400)]
        ev = FS.relation_evidence(a, 3 * a, g, B=200)
        self.assertTrue(ev["exact"])
        self.assertAlmostEqual(ev["b_equals_a_times"], 3.0)
        self.assertEqual(ev["violating_windows"], 0)
        self.assertEqual(ev["holds_share_ci95"], [1.0, 1.0])
        self.assertEqual(ev["support_blocks"], 20)
        self.assertAlmostEqual(ev["violation_per_block_upper95"], 1 - 0.025 ** (1 / 20))

    def test_relation_evidence_near_exact_is_reported_not_exact(self):
        rng = np.random.default_rng(2)
        a = rng.integers(1, 6, 400).astype(float)
        b = 3 * a
        b[7] = 1.0                                                 # one violating window
        g = [(("r", i // 20)) for i in range(400)]
        ev = FS.relation_evidence(a, b, g, B=300)
        self.assertFalse(ev["exact"])
        self.assertEqual(ev["violating_windows"], 1)
        self.assertEqual(ev["violating_blocks"], 1)
        self.assertLess(ev["holds_share"], 1.0)
        self.assertLess(ev["holds_share_ci95"][0], 1.0)
        self.assertIsNone(ev["violation_per_block_upper95"])

    def test_relation_support_includes_windows_where_only_one_feature_is_non_zero(self):
        rng = np.random.default_rng(6)
        a = rng.integers(1, 6, 400).astype(float)
        b = 3 * a
        b[3] = 0.0                                                 # a is non-zero, b is zero: a violation that must count in the support
        b[9] = 0.0
        g = [(("r", i // 20)) for i in range(400)]
        ev = FS.relation_evidence(a, b, g, B=100)
        self.assertEqual(ev["support_windows"], 400)
        self.assertEqual(ev["violating_windows"], 2)
        self.assertFalse(ev["exact"])

    def test_relation_tolerance_is_tight(self):
        a = np.arange(1, 401, dtype=float)
        b = 2 * a * (1 + 0.01 * (np.arange(400) % 2))               # 1% apart: not a constant multiple
        g = [(("r", i // 20)) for i in range(400)]
        self.assertIsNone(FS.relation_evidence(a, b, g, B=50))

    def test_relation_evidence_weak_or_unsupported_is_none(self):
        rng = np.random.default_rng(4)
        a = rng.integers(1, 6, 400).astype(float)
        g = [(("r", i // 20)) for i in range(400)]
        self.assertIsNone(FS.relation_evidence(a, rng.integers(1, 6, 400).astype(float), g, B=30))       # independent: not a relation
        self.assertIsNone(FS.relation_evidence(a[:10], a[:10] * 2, g[:10], B=30))                          # below the support limit
        self.assertIsNone(FS.relation_evidence(np.zeros(400), np.zeros(400), g, B=30))                    # no support at all (genuine zeros)

    def test_relation_evidence_ignores_unobserved_windows(self):
        a = np.arange(1, 101, dtype=float)
        b = 2 * a
        b[::2] = np.nan
        g = [(("r", i // 10)) for i in range(100)]
        ev = FS.relation_evidence(a, b, g, B=50)
        self.assertEqual(ev["support_windows"], 50)
        self.assertTrue(ev["exact"])

    def test_no_windows_of_one_label_gives_empty_record(self):
        r = FS.study(self.v5_windows(), ["v%d" % i for i in range(17)], B=20, v5_names=["f%d" % i for i in range(7)])
        self.assertEqual(r["v5_host"]["attack"]["rows"], 0)
        self.assertEqual(r["v1_entity"]["attack"]["pairs_tested"], 0)

    def test_profile_classes(self):
        self.assertEqual(FS.profile([np.nan, np.nan], "x")["class"], FS.UNAVAILABLE)
        self.assertEqual(FS.profile([0.0, np.nan], "x")["class"], FS.PARTIAL)
        self.assertTrue(FS.profile([0.0, np.nan], "x")["constant_on_observed"])
        self.assertEqual(FS.profile([0.0, 0.0], "x")["class"], FS.CONST_ZERO)
        self.assertEqual(FS.profile([2.0, 2.0], "x")["class"], FS.CONST_NONZERO)
        self.assertEqual(FS.profile([0.0, 1.0], "x")["class"], FS.VARIABLE)

    def test_v1_missing_values_use_the_pairwise_path_and_are_counted(self):
        _b, ev, data, sc = setup(n_base=600, ben_blocks=30, ben_len=30, attack_runs=20)
        from model_pipeline.gie import research_cache as RC
        names = list(RC._v1_module().BEHAVIORAL_FEATURES)
        for k, w in enumerate(ev):
            if k % 4 == 0:
                for v in w["v1"].values():
                    v[4] = None                                       # feature 4 unobserved in a quarter of the windows
        b = FS.study(ev, names, B=40)["v1_entity"]["benign"]
        self.assertEqual(b["features"][names[4]]["class"], FS.PARTIAL)
        self.assertGreater(b["rows_with_any_missing"], 0)
        flagged = {(x["a"], x["b"]): x for x in b["pairs_flagged_dependent"]}
        self.assertIn((names[0], names[1]), flagged)
        self.assertGreater(flagged[(names[0], names[4])]["windows_excluded_missing"], 0) if (names[0], names[4]) in flagged else None


class Mute(list):
    """Marks a calibration score list whose threshold at chosen budgets is removed (the scorer then flags nothing there)."""


class Sat(list):
    """Marks a calibration score list whose thresholds the test below replaces (so the scorer flags every window at chosen budgets)."""


class SaturationAmendment(unittest.TestCase):
    """Post-hoc amendment M4.2-A1 on SYNTHETIC data: the row labels, the pair label, the original label beside it and the flagged table."""

    @classmethod
    def setUpClass(cls):
        cls.base, cls.ev, cls.data, sc = setup(n_base=3000, ben_blocks=120, ben_len=50, attack_runs=40)
        cls.cal = {k: sc(k)["cal"] for k in "ABC"}
        cls.evs = {k: sc(k)["ev"] for k in "ABC"}
        cls.real_thresholds = staticmethod(P.thresholds)

    def run_pair(self, saturate_at, mute_a_at=()):
        """Pair A x S where S carries B's scores but flags every window at the budgets in saturate_at; A flags nothing at the budgets in mute_a_at."""
        cal = {"A": Mute(self.cal["A"]), "S": Sat(self.cal["B"])}
        evs = {"A": self.evs["A"], "S": self.evs["B"]}
        real = self.real_thresholds

        def fake(c, data, budgets=V.BUDGETS):
            out = real(c, data, budgets)
            if isinstance(c, Sat):
                for n in saturate_at:
                    out[n]["threshold"] = -1e18
            if isinstance(c, Mute):
                for n in mute_a_at:
                    out[n]["threshold"] = None
            return out

        with mock.patch.object(P, "thresholds", fake):
            return P.pair_analysis("A", "S", self.data, cal, evs, B=100), P.flagged_table(["A", "S"], self.data, cal, evs)

    def test_no_saturation_changes_nothing(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=100)
        self.assertEqual(p["label"], p["label_original"])
        self.assertFalse(p["label_changed_by_amendment"])
        for c in p["co_alert"].values():
            self.assertFalse(c["saturated"])
            self.assertEqual(c["label"], c["label_original"])
            self.assertNotEqual(c["label"], V.UNINFORMATIVE)
        self.assertEqual(p["label"], V.INDEPENDENT)

    def test_fully_saturated_scorer_cannot_make_a_pair_independent(self):
        p, _t = self.run_pair(V.BUDGETS)
        for c in p["co_alert"].values():
            self.assertTrue(c["saturated"])
            self.assertEqual(c["label"], V.UNINFORMATIVE)
            self.assertEqual(c["alerts_b"], c["n"])
        self.assertEqual(p["co_alert"]["200.0"]["ratio"], 1.0)                     # ratio 1 by construction
        self.assertEqual(p["co_alert"]["200.0"]["label_original"], V.INDEPENDENT)  # what v1 called it
        self.assertEqual(p["label_original"], V.INDEPENDENT)
        self.assertEqual(p["label"], V.INCONCLUSIVE)
        self.assertTrue(p["label_changed_by_amendment"])

    def test_mixed_saturated_and_informative_rows_keep_independence_from_the_informative_row(self):
        p, _t = self.run_pair((20.0, 50.0, 100.0))
        rows = p["co_alert"]
        self.assertTrue(all(rows[k]["saturated"] for k in ("20.0", "50.0", "100.0")))
        self.assertFalse(rows["200.0"]["saturated"])
        self.assertEqual(rows["200.0"]["label"], V.INDEPENDENT)
        self.assertEqual(rows["100.0"]["label"], V.UNINFORMATIVE)
        self.assertEqual(p["label"], V.INDEPENDENT)
        self.assertFalse(p["label_changed_by_amendment"])

    def test_saturation_only_where_the_row_is_saturated(self):
        p, _t = self.run_pair((200.0,))
        self.assertTrue(p["co_alert"]["200.0"]["saturated"])
        for k in ("20.0", "50.0", "100.0"):
            self.assertFalse(p["co_alert"][k]["saturated"])
            self.assertNotEqual(p["co_alert"][k]["label"], V.UNINFORMATIVE)
        self.assertEqual(p["label"], V.INCONCLUSIVE)          # the only defined row was the saturated one

    def test_undefined_rows_stay_undefined_and_are_not_called_saturated(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=100)
        c = p["co_alert"]["20.0"]
        self.assertEqual(c["status"], "UNDEFINED_LOW_EXPECTED")
        self.assertFalse(c["saturated"])
        self.assertIsNone(c["ratio"])

    def test_saturated_and_undefined_row_is_uninformative(self):
        p, _t = self.run_pair((20.0,), mute_a_at=(20.0,))
        self.assertEqual(p["co_alert"]["20.0"]["alerts_a"], 0)
        self.assertEqual(p["co_alert"]["20.0"]["status"], "UNDEFINED_LOW_EXPECTED")   # undefined ratio (low expected) AND saturated
        self.assertTrue(p["co_alert"]["20.0"]["saturated"])
        self.assertEqual(p["co_alert"]["20.0"]["label"], V.UNINFORMATIVE)

    def test_dependent_pair_stays_dependent_when_saturated(self):
        cal = {"A": self.cal["A"], "S": Sat(self.cal["C"])}
        evs = {"A": self.evs["A"], "S": self.evs["C"]}
        real = self.real_thresholds

        def fake(c, data, budgets=V.BUDGETS):
            out = real(c, data, budgets)
            if isinstance(c, Sat):
                for n in budgets:
                    out[n]["threshold"] = -1e18
            return out

        with mock.patch.object(P, "thresholds", fake):
            p = P.pair_analysis("A", "S", self.data, cal, evs, B=100)
        self.assertEqual(p["label_original"], V.DEPENDENT)
        self.assertEqual(p["label"], V.DEPENDENT)
        self.assertFalse(p["label_changed_by_amendment"])

    def test_row_records_flagged_fractions(self):
        p, _t = self.run_pair((200.0,))
        c = p["co_alert"]["200.0"]
        self.assertEqual(c["fraction_b"], 1.0)
        self.assertAlmostEqual(c["fraction_a"], c["alerts_a"] / c["n"])
        self.assertEqual(c["n"], len(self.data.benign))

    def test_flagged_table_counts_match_an_independent_recount(self):
        _p, t = self.run_pair((100.0,))
        self.assertEqual(set(t), {"A", "S"})
        th = self.real_thresholds(self.cal["A"], self.data)
        for n in V.BUDGETS:
            want = int(P.flags(self.evs["A"], th[n]["threshold"])[self.data.benign].sum())
            got = t["A"][str(n)]
            self.assertEqual(got["flagged"], want)
            self.assertEqual(got["benign_windows"], len(self.data.benign))
            self.assertAlmostEqual(got["fraction"], want / len(self.data.benign))
            self.assertFalse(got["saturated"])
        self.assertTrue(t["S"]["100.0"]["saturated"])
        self.assertEqual(t["S"]["100.0"]["flagged"], len(self.data.benign))
        self.assertFalse(t["S"]["50.0"]["saturated"])

    def test_flagged_table_counts_benign_windows_only(self):
        _p, t = self.run_pair((100.0,))
        n_all = len(self.data.ev)
        self.assertLess(len(self.data.benign), n_all)
        self.assertEqual(t["S"]["100.0"]["benign_windows"], len(self.data.benign))       # attack windows are not in the denominator
        self.assertEqual(t["S"]["100.0"]["flagged"], len(self.data.benign))

    def test_flagged_table_handles_a_scorer_with_no_threshold(self):
        cal = {"K": [0.0] * len(self.cal["A"])}
        with mock.patch.object(P, "thresholds", lambda c, d, budgets=V.BUDGETS: {n: {"threshold": None, "calibration_alerts_per_day": 0.0} for n in budgets}):
            t = P.flagged_table(["K"], self.data, cal, {"K": [0.0] * len(self.data.ev)})
        for c in t["K"].values():
            self.assertEqual(c["flagged"], 0)
            self.assertFalse(c["saturated"])


class RatioPowerAmendment(unittest.TestCase):
    """Post-hoc amendment M4.2-A2 and the additive observability fields, on SYNTHETIC data."""

    @classmethod
    def setUpClass(cls):
        cls.base, cls.ev, cls.data, sc = setup(n_base=3000, ben_blocks=120, ben_len=50, attack_runs=40)
        cls.cal = {k: sc(k)["cal"] for k in "ABC"}
        cls.evs = {k: sc(k)["ev"] for k in "ABC"}
        cls.real = staticmethod(P.thresholds)
        cls.b_sorted = np.sort(np.asarray(cls.evs["B"], dtype=float)[cls.data.benign])      # benign scores of B, ascending (no ties: continuous synthetic scores)

    def run_pair(self, budgets, flag_count, cal_a=None, evs=None):
        """Pair A x S where S carries B's scores and, at each budget in `budgets`, flags exactly the `flag_count` highest benign windows."""
        cal = {"A": cal_a or self.cal["A"], "S": Sat(self.cal["B"])}
        evs = evs or {"A": self.evs["A"], "S": self.evs["B"]}
        thr = self.b_sorted[len(self.b_sorted) - flag_count - 1] if flag_count < len(self.b_sorted) else self.b_sorted[0] - 1.0
        real = self.real

        def fake(c, data, bud=V.BUDGETS):
            out = real(c, data, bud)
            if isinstance(c, Sat):
                for n in budgets:
                    out[n]["threshold"] = float(thr)
            return out

        with mock.patch.object(P, "thresholds", fake):
            return P.pair_analysis("A", "S", self.data, cal, evs, B=100), P.flagged_table(["A", "S"], self.data, cal, evs)

    # ---- row fields
    def test_row_reports_the_exact_max_attainable_ratio(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=50)
        from fractions import Fraction
        for c in p["co_alert"].values():
            want = Fraction(c["n"], max(c["alerts_a"], c["alerts_b"]))
            self.assertEqual(c["max_attainable_ratio_exact"], str(want))
            self.assertEqual(c["max_attainable_ratio"], float(want))
            self.assertIsNone(c["uninformative_reason"])

    def test_max_attainable_ratio_is_none_when_neither_scorer_alerts(self):
        cal = {"A": Mute(self.cal["A"]), "B": Mute(self.cal["B"])}
        with mock.patch.object(P, "thresholds", lambda c, d, budgets=V.BUDGETS: {n: {"threshold": None, "calibration_alerts_per_day": 0.0} for n in budgets}):
            p = P.pair_analysis("A", "B", self.data, cal, {"A": self.evs["A"], "B": self.evs["B"]}, B=30)
        for c in p["co_alert"].values():
            self.assertIsNone(c["max_attainable_ratio"])
            self.assertIsNone(c["max_attainable_ratio_exact"])
            self.assertIsNone(c["uninformative_reason"])

    # ---- the rule through pair_analysis
    def test_a_majority_flagged_scorer_gives_a_low_power_row_and_no_independence(self):
        k = int(0.6 * len(self.data.benign))
        p, _t = self.run_pair(V.BUDGETS, k)
        for c in p["co_alert"].values():
            self.assertFalse(c["saturated"])
            self.assertEqual(c["uninformative_reason"], "low_power")
            self.assertEqual(c["label"], V.UNINFORMATIVE)
            self.assertLess(c["max_attainable_ratio"], 2.0)
            self.assertNotEqual(c["label_a1"], V.UNINFORMATIVE)          # A1 alone did not object
        self.assertEqual(p["label"], V.INCONCLUSIVE)
        self.assertNotEqual(p["label_a1"], V.INCONCLUSIVE)
        self.assertTrue(p["label_changed_by_a2"])
        self.assertTrue(p["label_changed_by_amendment"])
        self.assertEqual(p["label_original"], p["label_a1"])

    def test_exactly_half_flagged_is_informative_one_more_is_not(self):
        n = len(self.data.benign)
        self.assertEqual(n % 2, 0)
        p, _t = self.run_pair((200.0,), n // 2)
        c = p["co_alert"]["200.0"]
        self.assertEqual(c["alerts_b"], n // 2)
        self.assertEqual(c["max_attainable_ratio_exact"], "2")
        self.assertIsNone(c["uninformative_reason"])
        self.assertNotEqual(c["label"], V.UNINFORMATIVE)
        p, _t = self.run_pair((200.0,), n // 2 + 1)
        c = p["co_alert"]["200.0"]
        self.assertEqual(c["alerts_b"], n // 2 + 1)
        self.assertEqual(c["uninformative_reason"], "low_power")
        self.assertEqual(c["label"], V.UNINFORMATIVE)

    def test_low_power_at_some_budgets_only_keeps_independence_from_the_informative_rows(self):
        k = int(0.6 * len(self.data.benign))
        p, _t = self.run_pair((20.0, 50.0), k)
        self.assertEqual(p["co_alert"]["20.0"]["label"], V.UNINFORMATIVE)
        self.assertEqual(p["co_alert"]["50.0"]["label"], V.UNINFORMATIVE)
        self.assertNotEqual(p["co_alert"]["200.0"]["label"], V.UNINFORMATIVE)
        self.assertEqual(p["co_alert"]["200.0"]["label"], V.INDEPENDENT)
        self.assertEqual(p["label"], V.INDEPENDENT)
        self.assertFalse(p["label_changed_by_a2"])

    def test_saturation_keeps_its_own_reason_and_labels_are_kept_separately(self):
        p, _t = self.run_pair(V.BUDGETS, len(self.data.benign))
        for c in p["co_alert"].values():
            self.assertEqual(c["uninformative_reason"], "saturated")
            self.assertEqual(c["label_a1"], V.UNINFORMATIVE)
        self.assertEqual(p["label_original"], V.INDEPENDENT)
        self.assertEqual(p["label_a1"], V.INCONCLUSIVE)
        self.assertEqual(p["label"], V.INCONCLUSIVE)
        self.assertFalse(p["label_changed_by_a2"])                      # A2 adds nothing beyond A1 here
        self.assertTrue(p["label_changed_by_amendment"])

    def test_three_labels_on_an_ordinary_pair_agree(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=100)
        self.assertEqual({p["label"], p["label_a1"], p["label_original"]}, {V.INDEPENDENT})
        for c in p["co_alert"].values():
            self.assertEqual({c["label"], c["label_a1"], c["label_original"]} - {V.INCONCLUSIVE, V.INDEPENDENT}, set())
            self.assertEqual(c["label"], c["label_original"])

    def test_dependent_pair_stays_dependent_under_a2(self):
        p = P.pair_analysis("A", "C", self.data, self.cal, self.evs, B=100)
        self.assertEqual((p["label_original"], p["label_a1"], p["label"]), (V.DEPENDENT,) * 3)

    def test_dependent_by_correlation_with_all_rows_uninformative(self):
        cal = {"A": Sat(self.cal["A"]), "S": Sat(self.cal["C"])}
        evs = {"A": self.evs["A"], "S": self.evs["C"]}
        real = self.real

        def fake(c, data, bud=V.BUDGETS):
            out = real(c, data, bud)
            for n in bud:
                out[n]["threshold"] = -1e18
            return out

        with mock.patch.object(P, "thresholds", fake):
            p = P.pair_analysis("A", "S", self.data, cal, evs, B=100)
        self.assertTrue(all(c["label"] == V.UNINFORMATIVE for c in p["co_alert"].values()))
        self.assertEqual(p["label"], V.DEPENDENT)                        # the |rho| lower bound decides, not the flag rows
        self.assertGreater(p["rho"]["ci"][0], V.RHO_DEPENDENT)

    # ---- calibration rates beside evaluation counts
    def test_rows_carry_the_calibration_alert_rates(self):
        p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=30)
        ta, tb = self.real(self.cal["A"], self.data), self.real(self.cal["B"], self.data)
        for n in V.BUDGETS:
            c = p["co_alert"][str(n)]
            self.assertEqual(c["calibration_alerts_per_day_a"], ta[n]["calibration_alerts_per_day"])
            self.assertEqual(c["calibration_alerts_per_day_b"], tb[n]["calibration_alerts_per_day"])
            self.assertLessEqual(c["calibration_alerts_per_day_a"], n + 1e-9)

    def test_flagged_table_carries_calibration_rates_beside_the_evaluation_counts(self):
        _p, t = self.run_pair((100.0,), len(self.data.benign))
        th = self.real(self.cal["A"], self.data)
        for n in V.BUDGETS:
            self.assertEqual(t["A"][str(n)]["calibration_alerts_per_day"], th[n]["calibration_alerts_per_day"])
        self.assertFalse(t["S"]["100.0"]["calibration_alerts_per_day"] > 100.0 + 1e-9)     # the calibration rate stays within budget while the evaluation flags everything
        self.assertTrue(t["S"]["100.0"]["saturated"])

    def test_flagged_table_marks_a_majority_flagged_scorer(self):
        k = int(0.6 * len(self.data.benign))
        _p, t = self.run_pair((100.0,), k)
        self.assertTrue(t["S"]["100.0"]["majority_flagged"])
        self.assertFalse(t["S"]["100.0"]["saturated"])
        self.assertFalse(t["S"]["50.0"]["majority_flagged"])
        self.assertFalse(t["A"]["100.0"]["majority_flagged"])
        n = len(self.data.benign)
        _p, t = self.run_pair((100.0,), n // 2)
        self.assertFalse(t["S"]["100.0"]["majority_flagged"])            # exactly half is not a majority
        _p, t = self.run_pair((100.0,), n // 2 + 1)
        self.assertTrue(t["S"]["100.0"]["majority_flagged"])

    # ---- non-finite scores
    def nan_evs(self, key, idx):
        e = np.asarray(self.evs[key], dtype=float).copy()
        e[idx] = np.nan
        return e.tolist()

    def test_non_finite_benign_scores_are_counted_and_never_flagged(self):
        idx = self.data.benign[:600]
        evs = {"A": self.nan_evs("A", idx), "B": self.evs["B"]}
        cal = {"A": self.cal["A"], "B": self.cal["B"]}
        t = P.flagged_table(["A", "B"], self.data, cal, evs)
        real_flags = P.flags(np.asarray(evs["A"]), self.real(cal["A"], self.data)[200.0]["threshold"])[self.data.benign]
        row = t["A"]["200.0"]
        self.assertEqual(row["non_finite"], 600)
        self.assertEqual(row["benign_windows"], len(self.data.benign))
        self.assertEqual(row["scored"], len(self.data.benign) - 600)
        self.assertEqual(row["flagged"], int(real_flags.sum()))
        self.assertAlmostEqual(row["fraction_of_scored"], row["flagged"] / row["scored"])
        self.assertEqual(t["B"]["200.0"]["non_finite"], 0)
        self.assertAlmostEqual(t["B"]["200.0"]["fraction_of_scored"], t["B"]["200.0"]["fraction"])

    def test_a_scorer_saturated_on_its_scored_windows_is_reported_separately_from_the_rule(self):
        n = len(self.data.benign)
        idx = self.data.benign[: int(0.10 * n)]                          # 10% of the benign scores are not finite
        evs = {"A": self.evs["A"], "S": self.nan_evs("B", idx)}
        cal = {"A": self.cal["A"], "S": Sat(self.cal["B"])}
        real = self.real

        def fake(c, data, bud=V.BUDGETS):
            out = real(c, data, bud)
            if isinstance(c, Sat):
                for b in bud:
                    out[b]["threshold"] = -1e18
            return out

        with mock.patch.object(P, "thresholds", fake):
            t = P.flagged_table(["S"], self.data, cal, evs)
            p = P.pair_analysis("A", "S", self.data, cal, evs, B=50)
        row = t["S"]["100.0"]
        self.assertEqual(row["flagged"], n - len(idx))
        self.assertAlmostEqual(row["fraction"], 0.9)
        self.assertFalse(row["saturated"])                               # the rule counts all benign windows (unchanged denominator)
        self.assertTrue(row["saturated_on_scored"])                      # the scored-window view is reported beside it
        self.assertEqual(row["fraction_of_scored"], 1.0)
        self.assertTrue(row["majority_flagged"])
        self.assertEqual(p["non_finite_benign"], {"a": 0, "b": len(idx)})

    def test_an_all_non_finite_scorer_does_not_crash_and_flags_nothing(self):
        evs = {"A": [float("nan")] * len(self.data.ev)}
        cal = {"A": [float("nan")] * len(self.cal["A"])}
        t = P.flagged_table(["A"], self.data, cal, evs)
        for c in t["A"].values():
            self.assertEqual(c["flagged"], 0)
            self.assertEqual(c["non_finite"], len(self.data.benign))
            self.assertEqual(c["scored"], 0)
            self.assertIsNone(c["fraction_of_scored"])
            self.assertFalse(c["saturated"])
            self.assertFalse(c["saturated_on_scored"])
            self.assertFalse(c["majority_flagged"])
            self.assertIsNone(c["calibration_alerts_per_day"])

    def test_pair_reports_non_finite_counts_per_scorer(self):
        idx_a, idx_b = self.data.benign[:30], self.data.benign[100:107]
        evs = {"A": self.nan_evs("A", idx_a), "B": self.nan_evs("B", idx_b)}
        p = P.pair_analysis("A", "B", self.data, self.cal, evs, B=30)
        self.assertEqual(p["non_finite_benign"], {"a": 30, "b": 7})
        for c in p["co_alert"].values():
            self.assertEqual(c["n"], len(self.data.benign))               # the co-alert denominator is all benign windows

    def test_attack_window_non_finite_scores_are_not_counted(self):
        e = np.asarray(self.evs["A"], dtype=float).copy()
        e[self.data.attack[:10]] = np.nan
        t = P.flagged_table(["A"], self.data, {"A": self.cal["A"]}, {"A": e.tolist()})
        self.assertEqual(t["A"]["200.0"]["non_finite"], 0)

    def test_pair_attack_window_non_finite_scores_are_not_counted(self):
        ea = np.asarray(self.evs["A"], dtype=float).copy()
        eb = np.asarray(self.evs["B"], dtype=float).copy()
        ea[self.data.attack[:10]] = np.nan
        eb[self.data.attack[:5]] = np.nan
        p = P.pair_analysis("A", "B", self.data, self.cal, {"A": ea.tolist(), "B": eb.tolist()}, B=30)
        self.assertEqual(p["non_finite_benign"], {"a": 0, "b": 0})

    def test_each_scorer_gets_its_own_calibration_rate_in_a_pair_row(self):
        real = self.real

        def fake(c, data, bud=V.BUDGETS):
            out = real(c, data, bud)
            mark = 1.0 if list(c) == list(self.cal["A"]) else 2.0
            for n in bud:
                out[n]["calibration_alerts_per_day"] = mark * n / 10.0
            return out

        with mock.patch.object(P, "thresholds", fake):
            p = P.pair_analysis("A", "B", self.data, self.cal, self.evs, B=30)
        for n in V.BUDGETS:
            c = p["co_alert"][str(n)]
            self.assertEqual((c["calibration_alerts_per_day_a"], c["calibration_alerts_per_day_b"]), (n / 10.0, 2 * n / 10.0))


if __name__ == "__main__":
    unittest.main()
