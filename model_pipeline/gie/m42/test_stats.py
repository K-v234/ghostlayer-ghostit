"""Unit tests for stats.py. All data are SYNTHETIC."""
import unittest
from unittest import mock

import numpy as np

from model_pipeline.gie.m42 import stats as S
from model_pipeline.gie.m42 import vocab as V


class Basics(unittest.TestCase):
    def test_rank_ties_average(self):
        self.assertEqual(list(S.rank_avg([10, 20, 20, 30])), [1.0, 2.5, 2.5, 4.0])

    def test_spearman(self):
        self.assertAlmostEqual(S.spearman([1, 2, 3, 4, 5], [2, 4, 6, 8, 100]), 1.0)
        self.assertAlmostEqual(S.spearman([1, 2, 3, 4, 5], [5, 4, 3, 2, 1]), -1.0)

    def test_spearman_constant_or_short_is_none(self):
        self.assertIsNone(S.spearman([1, 1, 1, 1], [1, 2, 3, 4]))
        self.assertIsNone(S.spearman([1, 2], [1, 2]))

    def test_spearman_ignores_nan_pairs(self):
        self.assertAlmostEqual(S.spearman([1, 2, float("nan"), 4, 5], [1, 2, 9, 4, 5]), 1.0)

    def test_auroc(self):
        self.assertEqual(S.auroc([1, 2, 3, 4], [0, 0, 1, 1]), 1.0)
        self.assertEqual(S.auroc([4, 3, 2, 1], [0, 0, 1, 1]), 0.0)
        self.assertEqual(S.auroc([1, 1, 1, 1], [0, 0, 1, 1]), 0.5)
        self.assertIsNone(S.auroc([1, 2, 3], [0, 0, 0]))
        self.assertEqual(S.auroc([1, float("nan"), 3, 4], [0, 1, 1, 1]), 1.0)

    def test_exact_multiple(self):
        a = np.arange(0, 60, dtype=float)
        self.assertAlmostEqual(S.exact_multiple(a, a * 2.5), 2.5)
        self.assertEqual(S.exact_multiple(a, a), 1.0)
        b = a * 2.5
        b[10] += 1e-3
        self.assertIsNone(S.exact_multiple(a, b))
        c = a * 2.5
        c[0] = 1.0     # a zero where a is zero must stay zero
        self.assertIsNone(S.exact_multiple(a, c))
        self.assertIsNone(S.exact_multiple(a[:10], a[:10] * 2.0))       # too little support

    def test_blocks_and_resample_deterministic(self):
        bl = S.blocks_of(["a", "a", "b", "c", "c", "c"])
        self.assertEqual([len(b) for b in bl], [2, 1, 3])
        r1 = S.resample(np.random.default_rng(1), bl)
        r2 = S.resample(np.random.default_rng(1), bl)
        self.assertEqual(list(r1), list(r2))

    def test_blocks_never_split(self):
        bl = S.blocks_of(["a", "a", "b", "b", "b"])
        for _ in range(20):
            ii = list(S.resample(np.random.default_rng(_), bl))
            for blk in bl:
                cnt = [ii.count(int(j)) for j in blk]
                self.assertEqual(len(set(cnt)), 1)   # every row of a block is drawn the same number of times


class CoAlert(unittest.TestCase):
    def test_ratio_undefined_when_expected_small(self):
        self.assertIsNone(S.ratio_of(0, 0.0))
        self.assertIsNone(S.ratio_of(3, V.MIN_EXPECTED - 0.01))
        self.assertEqual(S.ratio_of(10, 5.0), 2.0)

    def test_zero_alerts_is_undefined_not_zero_or_one(self):
        fa = np.zeros(1000, dtype=bool)
        fb = np.ones(1000, dtype=bool)
        r = S.boot_coalert(fa, fb, list(range(1000)), B=50)
        self.assertIsNone(r["ratio"])
        self.assertIsNone(r["ci"])
        self.assertEqual(r["status"], "UNDEFINED_LOW_EXPECTED")
        self.assertEqual((r["alerts_a"], r["alerts_b"], r["observed"]), (0, 1000, 0))

    def test_independent_flags_give_defined_ratio_near_one(self):
        rng = np.random.default_rng(3)
        fa, fb = rng.random(20000) < 0.05, rng.random(20000) < 0.05
        r = S.boot_coalert(fa, fb, list(range(20000)), B=100)
        self.assertEqual(r["status"], "OK")
        self.assertTrue(r["ci"][0] < 1.0 < r["ci"][1])

    def test_identical_flags_give_high_ratio(self):
        rng = np.random.default_rng(4)
        f = rng.random(20000) < 0.05
        r = S.boot_coalert(f, f, list(range(20000)), B=100)
        self.assertGreater(r["ci"][0], V.RATIO_DEPENDENT)

    def test_interval_undefined_when_resamples_fall_below_expected(self):
        # 100 alerts concentrated in 5 of 100 blocks: the point expectation is exactly 5 (defined) but about half the resamples hold too few alert blocks
        fa = np.zeros(2000, dtype=bool)
        fa[:100] = True
        groups = [i // 20 for i in range(2000)]
        r = S.boot_coalert(fa, fa, groups, B=200)
        self.assertEqual(r["status"], "INTERVAL_UNDEFINED")
        self.assertIsNone(r["ratio"])
        self.assertIsNone(r["ci"])
        self.assertGreater(r["excluded_resamples"], V.MAX_UNDEFINED_SHARE * 200)


def co(ratio, ci):
    return {"ratio": ratio, "ci": ci, "status": "OK" if ratio is not None else "UNDEFINED_LOW_EXPECTED"}


def rho(lo, hi, status="OK"):
    return {"status": status, "abs_rho": (lo + hi) / 2, "ci": [lo, hi] if status == "OK" else None}


class Labels(unittest.TestCase):
    def test_dependent_by_rho(self):
        self.assertEqual(S.label_budget(rho(0.70, 0.9), co(None, None)), V.DEPENDENT)
        self.assertNotEqual(S.label_budget(rho(0.69, 0.9), co(None, None)), V.DEPENDENT)

    def test_dependent_by_ratio(self):
        self.assertEqual(S.label_budget(rho(0.1, 0.2), co(3.0, [2.0, 4.0])), V.DEPENDENT)
        self.assertNotEqual(S.label_budget(rho(0.1, 0.2), co(3.0, [1.99, 4.0])), V.DEPENDENT)

    def test_independent_needs_everything(self):
        self.assertEqual(S.label_budget(rho(0.0, 0.29), co(1.0, [0.8, 1.5])), V.INDEPENDENT)

    def test_wide_ratio_interval_is_not_independent(self):
        # the owner's correction: [0.5, 3.0] contains 1 but allows substantial dependence
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(1.0, [0.5, 3.0])), V.INCONCLUSIVE)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(1.0, [0.5, 2.0])), V.INCONCLUSIVE)     # upper bound must be BELOW 2
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(1.0, [0.5, 1.99])), V.INDEPENDENT)

    def test_interval_must_contain_one(self):
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(1.5, [1.2, 1.8])), V.INCONCLUSIVE)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(0.5, [0.3, 0.9])), V.INCONCLUSIVE)

    def test_rho_upper_must_be_below_limit(self):
        self.assertEqual(S.label_budget(rho(0.0, 0.30), co(1.0, [0.8, 1.2])), V.INCONCLUSIVE)

    def test_undefined_ratio_never_independent(self):
        self.assertEqual(S.label_budget(rho(0.0, 0.05), co(None, None)), V.INCONCLUSIVE)

    def test_ratio_without_interval_is_treated_as_undefined(self):
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(3.0, None)), V.INCONCLUSIVE)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), co(None, [2.5, 3.5])), V.INCONCLUSIVE)

    def test_undefined_rho_is_inconclusive(self):
        self.assertEqual(S.label_budget(rho(0, 0, "UNDEFINED"), co(5.0, [3.0, 6.0])), V.INCONCLUSIVE)
        self.assertEqual(S.label_pair(rho(0, 0, "UNDEFINED"), {"20.0": (co(5.0, [3.0, 6.0]), V.DEPENDENT)}), V.INCONCLUSIVE)

    def test_pair_any_dependent_budget_wins(self):
        per = {"20.0": (co(1.0, [0.8, 1.2]), V.INDEPENDENT), "200.0": (co(3.0, [2.5, 3.5]), V.DEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.DEPENDENT)

    def test_pair_independent_needs_a_defined_budget(self):
        per = {"20.0": (co(None, None), V.INCONCLUSIVE), "50.0": (co(None, None), V.INCONCLUSIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_pair_independent_ignores_undefined_budgets(self):
        per = {"20.0": (co(None, None), V.INCONCLUSIVE), "200.0": (co(1.0, [0.8, 1.2]), V.INDEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INDEPENDENT)

    def test_pair_not_independent_if_a_defined_budget_is_inconclusive(self):
        per = {"100.0": (co(1.0, [0.5, 3.0]), V.INCONCLUSIVE), "200.0": (co(1.0, [0.8, 1.2]), V.INDEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_pair_dependent_by_rho_even_without_budgets(self):
        self.assertEqual(S.label_pair(rho(0.75, 0.95), {}), V.DEPENDENT)


class Bootstrap(unittest.TestCase):
    def test_boot_spearman_constant_undefined(self):
        r = S.boot_abs_spearman([1.0] * 50, list(range(50)), list(range(50)), B=20)
        self.assertEqual(r["status"], "UNDEFINED")
        self.assertIsNone(r["ci"])

    def test_boot_spearman_dependent(self):
        x = np.arange(200, dtype=float)
        r = S.boot_abs_spearman(x, x * 2, [i // 10 for i in range(200)], B=100)
        self.assertEqual(r["status"], "OK")
        self.assertGreater(r["ci"][0], 0.99)

    def test_boot_spearman_deterministic(self):
        rng = np.random.default_rng(0)
        a, b = rng.normal(size=300), rng.normal(size=300)
        g = [i // 10 for i in range(300)]
        self.assertEqual(S.boot_abs_spearman(a, b, g, B=60), S.boot_abs_spearman(a, b, g, B=60))

    def test_run_blocks_give_wider_interval_than_windows(self):
        # windows inside a block are copies: resampling windows would look far more certain than resampling blocks
        rng = np.random.default_rng(5)
        base_a, base_b = rng.normal(size=10), rng.normal(size=10)
        a, b = np.repeat(base_a, 30), np.repeat(base_b, 30)
        g = [i // 30 for i in range(300)]
        blk = S.boot_abs_spearman(a, b, g, B=200)
        win = S.boot_abs_spearman(a, b, list(range(300)), B=200)
        self.assertGreater(blk["ci"][1] - blk["ci"][0], win["ci"][1] - win["ci"][0])

    def test_paired_diff_same_scores_is_zero(self):
        rng = np.random.default_rng(2)
        s = rng.normal(size=200)
        y = (np.arange(200) % 2).astype(int)
        d = S.paired_auroc_diff(s, s, y, [i // 5 for i in range(200)], B=50)
        self.assertEqual(d["point"], 0.0)
        self.assertEqual(d["ci"], [0.0, 0.0])

    def test_boot_auroc_noise_interval_contains_half(self):
        rng = np.random.default_rng(7)
        s = rng.normal(size=400)
        y = (np.arange(400) % 2).astype(int)
        r = S.boot_auroc(s, y, [i // 8 for i in range(400)], B=100)
        self.assertLess(r["ci"][0], 0.5)

    def test_jaccard(self):
        self.assertEqual(S.jaccard([1, 2], [2, 3]), 1 / 3)
        self.assertIsNone(S.jaccard([], []))

class MutationHoles(unittest.TestCase):
    """Tests added after the mutation check found gaps."""

    def test_undefined_rho_status_with_an_interval_is_inconclusive(self):
        rho = {"status": "INTERVAL_UNDEFINED", "ci": [0.9, 0.95]}
        self.assertEqual(S.label_budget(rho, {"ratio": 5.0, "ci": [4.0, 6.0]}), V.INCONCLUSIVE)

    def test_pair_level_dependent_rho_boundary_is_inclusive(self):
        rho = {"status": "OK", "ci": [V.RHO_DEPENDENT, 0.9]}
        per = {"20": ({"ratio": None, "ci": None}, V.INCONCLUSIVE)}
        self.assertEqual(S.label_pair(rho, per), V.DEPENDENT)
        rho = {"status": "OK", "ci": [V.RHO_DEPENDENT - 0.01, 0.9]}
        self.assertEqual(S.label_pair(rho, per), V.INCONCLUSIVE)

    def test_too_many_unusable_correlation_resamples_give_undefined_interval(self):
        a = np.arange(40, dtype=float)
        b = a.copy()
        groups = [i // 2 for i in range(40)]
        real = S.spearman
        calls = {"n": 0}

        def flaky(x, y):
            calls["n"] += 1
            return None if calls["n"] > 1 and calls["n"] % 5 == 0 else real(x, y)     # 20% of resamples unusable
        with mock.patch.object(S, "spearman", flaky):
            r = S.boot_abs_spearman(a, b, groups, B=100)
        self.assertEqual(r["status"], "INTERVAL_UNDEFINED")
        self.assertIsNone(r["ci"])

    def test_paired_interval_needs_nearly_all_resamples(self):
        rng = np.random.default_rng(0)
        y = np.array([0] * 100 + [1] * 100)
        s1 = rng.normal(size=200) + y
        s2 = rng.normal(size=200)
        groups = [i % 40 for i in range(200)]
        real = S.auroc
        calls = {"n": 0}

        def flaky(s, yy):
            calls["n"] += 1
            return None if calls["n"] > 2 and calls["n"] % 2 == 1 and (calls["n"] // 2) % 5 == 0 else real(s, yy)    # every 5th resample unusable (20%)
        with mock.patch.object(S, "auroc", flaky):
            d = S.paired_auroc_diff(s1, s2, y, groups, B=100)
        self.assertLess(d["usable"], 95)
        self.assertIsNone(d["ci"])


def cc(ratio, ci, n=230, a=10, b=10):
    """A co-alert record WITH the flagged counts (the amendment reads them)."""
    d = co(ratio, ci)
    d.update({"n": n, "alerts_a": a, "alerts_b": b})
    return d


class Saturation(unittest.TestCase):
    """Post-hoc amendment M4.2-A1. A row where either scorer flags at least 95% of benign windows is UNINFORMATIVE; UNINFORMATIVE rows never make a pair INDEPENDENT."""

    def test_constants(self):
        self.assertEqual(V.SATURATION_SHARE, 0.95)
        self.assertEqual(V.UNINFORMATIVE, "UNINFORMATIVE")
        self.assertNotIn(V.UNINFORMATIVE, (V.INDEPENDENT, V.DEPENDENT, V.INCONCLUSIVE))
        self.assertIn("POST-HOC", V.AMENDMENT["status"])
        self.assertIn("not an originally pre-registered rule", V.AMENDMENT["status"])
        self.assertEqual(V.AMENDMENT["original_study_version"], "m42.study.v1")
        self.assertNotEqual(V.STUDY_VERSION, "m42.study.v1")

    def test_boundary_exactly_95_percent_is_saturated(self):
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=20, a=19, b=0)))      # 19/20 = 0.95 exactly
        self.assertFalse(S.is_saturated(cc(1.0, [1.0, 1.0], n=20, a=18, b=0)))
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=100, a=95, b=0)))
        self.assertFalse(S.is_saturated(cc(1.0, [1.0, 1.0], n=100, a=94, b=0)))

    def test_boundary_on_the_real_sample_size(self):
        self.assertFalse(S.is_saturated(cc(1.0, [1.0, 1.0], n=230, a=218, b=0)))   # 0.9478
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=230, a=219, b=0)))    # 0.9522
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=230, a=230, b=0)))

    def test_either_scorer_triggers_it(self):
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=100, a=3, b=96)))
        self.assertTrue(S.is_saturated(cc(1.0, [1.0, 1.0], n=100, a=96, b=3)))
        self.assertFalse(S.is_saturated(cc(1.0, [1.0, 1.0], n=100, a=94, b=94)))   # two high but unsaturated scorers are not saturated

    def test_missing_or_empty_counts_are_never_saturated(self):
        self.assertFalse(S.is_saturated(co(1.0, [1.0, 1.0])))
        self.assertFalse(S.is_saturated({"n": 0, "alerts_a": 0, "alerts_b": 0}))
        self.assertFalse(S.is_saturated({"n": 10, "alerts_a": None, "alerts_b": 10}))

    def test_saturated_row_is_uninformative_not_independent(self):
        c = cc(1.0, [1.0, 1.0], n=230, a=230, b=10)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), c, rule=V.RULE_V1), V.INDEPENDENT)      # the original label
        self.assertEqual(S.label_budget(rho(0.0, 0.1), c), V.UNINFORMATIVE)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), c, rule=V.RULE_A1), V.UNINFORMATIVE)

    def test_saturated_row_is_uninformative_whatever_else_is_true(self):
        self.assertEqual(S.label_budget(rho(0, 0, "UNDEFINED"), cc(None, None, a=230)), V.UNINFORMATIVE)
        self.assertEqual(S.label_budget(rho(0.8, 0.9), cc(1.0, [1.0, 1.0], a=230)), V.UNINFORMATIVE)   # a row label only; pair-level DEPENDENT by rho is tested below

    def test_unsaturated_rows_keep_the_original_label(self):
        for r, c in ((rho(0.0, 0.1), cc(1.0, [0.8, 1.2], a=100)), (rho(0.0, 0.1), cc(3.0, [2.5, 3.5], a=100)), (rho(0.0, 0.3), cc(1.0, [0.8, 1.2], a=100)),
                     (rho(0.7, 0.9), cc(None, None, a=100)), (rho(0.0, 0.1), cc(None, None, a=100))):
            self.assertEqual(S.label_budget(r, c), S.label_budget(r, c, rule=V.RULE_V1))

    def test_original_flag_never_gives_uninformative(self):
        self.assertNotEqual(S.label_budget(rho(0.0, 0.1), cc(None, None, a=230), rule=V.RULE_V1), V.UNINFORMATIVE)

    def test_pair_with_only_saturated_defined_rows_is_not_independent(self):
        per = {"100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_six_pair_pattern_undefined_rows_plus_saturated_rows_is_inconclusive(self):
        per = {"20.0": (cc(None, None, a=230), V.UNINFORMATIVE), "50.0": (cc(None, None, a=230), V.UNINFORMATIVE),
               "100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)
        orig = {n: (c, S.label_budget(rho(0.0, 0.1), c, rule=V.RULE_V1)) for n, (c, _l) in per.items()}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), orig), V.INDEPENDENT)       # what v1 said

    def test_mixed_rows_one_informative_independent_row_is_enough(self):
        per = {"20.0": (cc(None, None, a=10), V.INCONCLUSIVE), "100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(1.0, [0.6, 1.3], a=16, b=14), V.INDEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INDEPENDENT)

    def test_mixed_rows_an_informative_inconclusive_row_still_blocks(self):
        per = {"100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(1.0, [0.2, 3.0], a=16, b=14), V.INCONCLUSIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_mixed_rows_an_undefined_informative_row_does_not_make_independence(self):
        per = {"50.0": (cc(None, None, a=10), V.INCONCLUSIVE), "200.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_a_defined_ratio_row_labelled_uninformative_is_not_counted_even_if_the_record_looks_fine(self):
        per = {"200.0": (cc(1.0, [0.9, 1.1], a=10), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_pair_dependent_by_rho_is_unaffected_by_saturation(self):
        per = {"100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.75, 0.95), per), V.DEPENDENT)
        self.assertEqual(S.label_pair(rho(0.75, 0.95), {}), V.DEPENDENT)

    def test_a_dependent_informative_row_still_makes_the_pair_dependent(self):
        per = {"100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(3.0, [2.5, 3.5], a=16, b=14), V.DEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.DEPENDENT)

    def test_undefined_rho_stays_inconclusive(self):
        per = {"200.0": (cc(1.0, [0.9, 1.1], a=10), V.INDEPENDENT)}
        self.assertEqual(S.label_pair(rho(0, 0, "UNDEFINED"), per), V.INCONCLUSIVE)


class RecordedLinuxRun1(unittest.TestCase):
    """The seven pairs that the FIRST owner-run Linux replay (study version m42.study.v1, host vm-test, run digest f6076121d3b92136, code 24c29a3) labelled INDEPENDENT, entered
    as the recorded rows (flagged counts, co-alert counts, ratios, rho intervals). The amendment is applied to these recorded rows only; nothing is re-run and no score is recomputed.
    Each row: budget, alerts_a, alerts_b, observed, expected, ratio, ci."""
    N = 230
    PAIRS = {
        ("e1_mahalanobis_v5", "e1_ewma_mahalanobis_v5"): ([0.007, 0.208], [("20.0", 230, 1, 1, 1.0, None, None), ("50.0", 230, 9, 9, 9.0, None, None), ("100.0", 230, 10, 10, 10.0, 1.0, [1.0, 1.0]), ("200.0", 230, 11, 11, 11.0, 1.0, [1.0, 1.0])]),
        ("e1_mahalanobis_v5", "e3_ewma_mahalanobis"): ([0.008, 0.22], [("20.0", 230, 4, 4, 4.0, None, None), ("50.0", 230, 12, 12, 12.0, 1.0, [1.0, 1.0]), ("100.0", 230, 14, 14, 14.0, 1.0, [1.0, 1.0]), ("200.0", 230, 16, 16, 16.0, 1.0, [1.0, 1.0])]),
        ("e1_robust_covariance_v5", "e1_ewma_mahalanobis_v5"): ([0.005, 0.189], [("20.0", 154, 1, 1, 0.67, None, None), ("50.0", 188, 9, 8, 7.36, None, None), ("100.0", 230, 10, 10, 10.0, 1.0, [1.0, 1.0]), ("200.0", 230, 11, 11, 11.0, 1.0, [1.0, 1.0])]),
        ("e1_robust_covariance_v5", "e3_ewma_mahalanobis"): ([0.003, 0.191], [("20.0", 154, 4, 2, 2.68, None, None), ("50.0", 188, 12, 11, 9.81, None, None), ("100.0", 230, 14, 14, 14.0, 1.0, [1.0, 1.0]), ("200.0", 230, 16, 16, 16.0, 1.0, [1.0, 1.0])]),
        ("e1_ewma_mahalanobis_v5", "e3_mahalanobis"): ([0.007, 0.204], [("20.0", 1, 230, 1, 1.0, None, None), ("50.0", 9, 230, 9, 9.0, None, None), ("100.0", 10, 230, 10, 10.0, 1.0, [1.0, 1.0]), ("200.0", 11, 230, 11, 11.0, 1.0, [1.0, 1.0])]),
        ("e3_mahalanobis", "e3_ewma_mahalanobis"): ([0.007, 0.217], [("20.0", 230, 4, 4, 4.0, None, None), ("50.0", 230, 12, 12, 12.0, 1.0, [1.0, 1.0]), ("100.0", 230, 14, 14, 14.0, 1.0, [1.0, 1.0]), ("200.0", 230, 16, 16, 16.0, 1.0, [1.0, 1.0])]),
        ("e3_ewma_mahalanobis", "e3_snn_mean_of_10_seeds"): ([0.002, 0.158], [("20.0", 4, 115, 2, 2.0, None, None), ("50.0", 12, 139, 6, 7.25, None, None), ("100.0", 14, 150, 8, 9.13, None, None), ("200.0", 16, 166, 11, 11.55, 0.953, [0.614, 1.306])]),
    }

    def rows(self, key, rule):
        rci, rows = self.PAIRS[key]
        r = rho(rci[0], rci[1])
        per = {}
        for b, a, bb, obs, exp, ratio, ci in rows:
            c = {"n": self.N, "alerts_a": a, "alerts_b": bb, "observed": obs, "expected": exp, "ratio": ratio, "ci": ci, "status": "OK" if ratio is not None else "UNDEFINED"}
            per[b] = (c, S.label_budget(r, c, rule=rule))
        return r, per

    def test_the_original_rule_reproduces_the_recorded_labels(self):
        for key in self.PAIRS:
            r, per = self.rows(key, V.RULE_V1)
            self.assertEqual(S.label_pair(r, per), V.INDEPENDENT, key)
            for b, (c, l) in per.items():
                self.assertEqual(l, V.INDEPENDENT if c["ratio"] is not None else V.INCONCLUSIVE, (key, b))

    def test_the_six_pairs_that_relied_on_saturated_rows_are_reclassified(self):
        six = [k for k in self.PAIRS if k != ("e3_ewma_mahalanobis", "e3_snn_mean_of_10_seeds")]
        self.assertEqual(len(six), 6)
        for key in six:
            r, per = self.rows(key, V.RULE_A1)
            self.assertEqual(S.label_pair(r, per), V.INCONCLUSIVE, key)
            for b, (c, l) in per.items():
                if c["ratio"] is not None:
                    self.assertTrue(S.is_saturated(c), (key, b))            # every defined row of these six was saturated
                    self.assertEqual(l, V.UNINFORMATIVE, (key, b))

    def test_the_one_pair_with_an_informative_row_stays_independent(self):
        key = ("e3_ewma_mahalanobis", "e3_snn_mean_of_10_seeds")
        r, per = self.rows(key, V.RULE_A1)
        self.assertEqual(S.label_pair(r, per), V.INDEPENDENT)
        self.assertFalse(any(S.is_saturated(c) for c, _l in per.values()))
        self.assertEqual(per["200.0"][1], V.INDEPENDENT)


class RatioPower(unittest.TestCase):
    """Post-hoc amendment M4.2-A2. A row's co-alert ratio evidence is UNINFORMATIVE when n / max(alerts_A, alerts_B) < 2 (either scorer flags more than half of the benign windows)."""

    def test_constant_and_rule_sets(self):
        self.assertEqual(V.INFORMATIVE_MAX_RATIO, 2.0)
        self.assertEqual(V.INFORMATIVE_MAX_RATIO, V.RATIO_DEPENDENT)
        self.assertEqual(V.RULES, ("v1", "a1", "a2"))
        self.assertEqual(V.RULE_CURRENT, V.RULE_A2)
        self.assertIn("POST-HOC", V.AMENDMENT_A2["status"])
        self.assertIn("not an originally pre-registered rule", V.AMENDMENT_A2["status"])
        self.assertEqual(V.AMENDMENT_A2["builds_on"], "M4.2-A1")
        self.assertEqual(V.STUDY_VERSION, "m42.study.v1-amend2")
        self.assertNotIn(V.STUDY_VERSION, ("m42.study.v1", V.A1_STUDY_VERSION))

    def test_max_attainable_ratio_is_exact_and_uses_the_larger_alert_count(self):
        from fractions import Fraction
        self.assertEqual(S.max_attainable_ratio(cc(1.0, [1.0, 1.0], n=230, a=16, b=166)), Fraction(230, 166))
        self.assertEqual(S.max_attainable_ratio(cc(1.0, [1.0, 1.0], n=230, a=166, b=16)), Fraction(115, 83))      # reduced fraction, order of A and B does not matter
        self.assertEqual(S.max_attainable_ratio(cc(1.0, [1.0, 1.0], n=230, a=10, b=10)), Fraction(23))
        self.assertAlmostEqual(float(S.max_attainable_ratio(cc(1.0, [1.0, 1.0], n=230, a=16, b=166))), 1.3855, places=4)

    def test_max_attainable_ratio_is_none_without_counts_or_alerts(self):
        self.assertIsNone(S.max_attainable_ratio(co(1.0, [1.0, 1.0])))
        self.assertIsNone(S.max_attainable_ratio({"n": 0, "alerts_a": 0, "alerts_b": 0}))
        self.assertIsNone(S.max_attainable_ratio({"n": 230, "alerts_a": 0, "alerts_b": 0}))
        self.assertIsNone(S.max_attainable_ratio({"n": 230, "alerts_a": None, "alerts_b": 5}))
        self.assertFalse(S.is_low_power(co(1.0, [1.0, 1.0])))
        self.assertFalse(S.is_low_power({"n": 230, "alerts_a": 0, "alerts_b": 0}))

    def test_boundary_exactly_two_is_informative_below_two_is_not(self):
        self.assertFalse(S.is_low_power(cc(1.0, [0.8, 1.2], n=20, a=10, b=1)))        # 20/10 = 2 exactly
        self.assertTrue(S.is_low_power(cc(1.0, [0.8, 1.2], n=20, a=11, b=1)))         # 20/11 = 1.82
        self.assertFalse(S.is_low_power(cc(1.0, [0.8, 1.2], n=230, a=115, b=4)))      # 230/115 = 2 exactly: the 20/day SNN row
        self.assertTrue(S.is_low_power(cc(1.0, [0.8, 1.2], n=230, a=4, b=116)))       # 230/116 = 1.98
        self.assertTrue(S.is_low_power(cc(1.0, [0.8, 1.2], n=230, a=16, b=166)))

    def test_equivalent_to_more_than_half_flagged(self):
        for n in (1, 2, 3, 7, 20, 100, 230, 231):
            for m in range(1, n + 1):
                self.assertEqual(S.is_low_power({"n": n, "alerts_a": m, "alerts_b": 0}), 2 * m > n, (n, m))

    def test_rule_sets_differ_only_where_they_should(self):
        sat = cc(1.0, [1.0, 1.0], a=230, b=10)
        low = cc(0.95, [0.6, 1.3], n=230, a=16, b=166)
        ok = cc(1.0, [0.8, 1.2], n=230, a=16, b=14)
        self.assertIsNone(S.uninformative_reason(sat, V.RULE_V1))
        self.assertIsNone(S.uninformative_reason(low, V.RULE_V1))
        self.assertEqual(S.uninformative_reason(sat, V.RULE_A1), "saturated")
        self.assertIsNone(S.uninformative_reason(low, V.RULE_A1))                        # A1 alone does not call a 72% scorer uninformative
        self.assertEqual(S.uninformative_reason(sat, V.RULE_A2), "saturated")            # saturation is reported first
        self.assertEqual(S.uninformative_reason(low, V.RULE_A2), "low_power")
        self.assertIsNone(S.uninformative_reason(ok, V.RULE_A2))
        self.assertEqual(S.uninformative_reason(low), "low_power")                       # the default is the current rule

    def test_an_unknown_rule_set_is_refused(self):
        with self.assertRaises(ValueError):
            S.uninformative_reason(cc(1.0, [1.0, 1.0]), "a3")
        with self.assertRaises(ValueError):
            S.label_budget(rho(0.0, 0.1), cc(1.0, [1.0, 1.0]), rule="nope")

    def test_low_power_row_is_independent_under_v1_and_a1_and_uninformative_under_a2(self):
        c = cc(0.953, [0.614, 1.306], n=230, a=16, b=166)
        r = rho(0.002, 0.158)
        self.assertEqual(S.label_budget(r, c, rule=V.RULE_V1), V.INDEPENDENT)
        self.assertEqual(S.label_budget(r, c, rule=V.RULE_A1), V.INDEPENDENT)
        self.assertEqual(S.label_budget(r, c, rule=V.RULE_A2), V.UNINFORMATIVE)
        self.assertEqual(S.label_budget(r, c), V.UNINFORMATIVE)

    def test_a_row_at_the_boundary_keeps_its_label(self):
        c = cc(1.0, [0.8, 1.2], n=230, a=115, b=16)
        self.assertEqual(S.label_budget(rho(0.0, 0.1), c), V.INDEPENDENT)

    def test_rows_with_enough_power_are_unchanged_by_a2(self):
        for r, c in ((rho(0.0, 0.1), cc(1.0, [0.8, 1.2], n=230, a=100, b=10)), (rho(0.0, 0.1), cc(3.0, [2.5, 3.5], n=230, a=100, b=10)),
                     (rho(0.0, 0.3), cc(1.0, [0.8, 1.2], n=230, a=16, b=14)), (rho(0.7, 0.9), cc(None, None, n=230, a=100, b=10)),
                     (rho(0.0, 0.1), cc(None, None, n=230, a=100, b=10)), (rho(0.0, 0.1), cc(1.0, [0.5, 3.0], n=230, a=16, b=14))):
            self.assertEqual(S.label_budget(r, c, rule=V.RULE_A2), S.label_budget(r, c, rule=V.RULE_A1))

    def test_pair_with_only_low_power_defined_rows_is_not_independent(self):
        r = rho(0.0, 0.1)
        per = {b: (cc(0.95, [0.6, 1.3], a=16, b=166), V.UNINFORMATIVE) for b in ("100.0", "200.0")}
        self.assertEqual(S.label_pair(r, per), V.INCONCLUSIVE)

    def test_pair_with_an_informative_independent_row_and_low_power_rows_is_independent(self):
        per = {"50.0": (cc(0.95, [0.6, 1.3], a=16, b=166), V.UNINFORMATIVE), "200.0": (cc(1.0, [0.8, 1.2], a=16, b=14), V.INDEPENDENT)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INDEPENDENT)

    def test_an_informative_inconclusive_row_still_blocks_independence(self):
        per = {"50.0": (cc(0.95, [0.6, 1.3], a=16, b=166), V.UNINFORMATIVE), "200.0": (cc(1.0, [0.2, 3.0], a=16, b=14), V.INCONCLUSIVE)}
        self.assertEqual(S.label_pair(rho(0.0, 0.1), per), V.INCONCLUSIVE)

    def test_pair_dependent_by_rho_stays_dependent_when_every_row_is_uninformative(self):
        per = {"100.0": (cc(1.0, [1.0, 1.0], a=230), V.UNINFORMATIVE), "200.0": (cc(0.9, [0.7, 1.1], a=16, b=166), V.UNINFORMATIVE)}
        self.assertEqual(S.label_pair(rho(0.75, 0.95), per), V.DEPENDENT)

    def test_low_power_row_cannot_carry_a_dependent_ratio_label_in_a2(self):
        c = cc(3.0, [2.5, 3.5], n=230, a=16, b=166)            # an impossible ratio for these counts (max 1.39): never trusted
        self.assertEqual(S.label_budget(rho(0.0, 0.1), c, rule=V.RULE_A2), V.UNINFORMATIVE)


class RecordedLinuxRun1ThreeWay(unittest.TestCase):
    """The seven pairs the first owner-run Linux replay labelled INDEPENDENT (same recorded rows as RecordedLinuxRun1), labelled by the three rule sets separately: v1 (original),
    A1 (saturation) and A2 (ratio power, current). Applied to recorded counts only; nothing is re-run."""
    P = RecordedLinuxRun1.PAIRS
    SEVENTH = ("e3_ewma_mahalanobis", "e3_snn_mean_of_10_seeds")

    def label(self, key, rule):
        helper = RecordedLinuxRun1("rows")
        r, per = helper.rows(key, rule)
        return S.label_pair(r, per), per

    def test_v1_labels_all_seven_independent(self):
        for key in self.P:
            self.assertEqual(self.label(key, V.RULE_V1)[0], V.INDEPENDENT, key)

    def test_a1_labels_six_inconclusive_and_one_independent(self):
        got = {k: self.label(k, V.RULE_A1)[0] for k in self.P}
        self.assertEqual([k for k, v in got.items() if v == V.INDEPENDENT], [self.SEVENTH])
        self.assertEqual(sum(1 for v in got.values() if v == V.INCONCLUSIVE), 6)

    def test_a2_labels_all_seven_inconclusive(self):
        for key in self.P:
            self.assertEqual(self.label(key, V.RULE_A2)[0], V.INCONCLUSIVE, key)
            self.assertEqual(self.label(key, V.RULE_V1)[0], V.INDEPENDENT, key)        # the original label is still reproducible beside it

    def test_the_seventh_pair_is_uninformative_because_of_low_power_not_saturation(self):
        _l, per = self.label(self.SEVENTH, V.RULE_A2)
        c, lab = per["200.0"]
        self.assertFalse(S.is_saturated(c))
        self.assertTrue(S.is_low_power(c))
        self.assertEqual(S.uninformative_reason(c, V.RULE_A2), "low_power")
        self.assertEqual(lab, V.UNINFORMATIVE)
        self.assertAlmostEqual(float(S.max_attainable_ratio(c)), 230 / 166)
        self.assertLess(230 / 166, V.INFORMATIVE_MAX_RATIO)

    def test_the_other_six_stay_uninformative_because_they_are_saturated(self):
        for key in self.P:
            if key == self.SEVENTH:
                continue
            _l, per = self.label(key, V.RULE_A2)
            for b, (c, lab) in per.items():
                if c["ratio"] is not None:
                    self.assertEqual(S.uninformative_reason(c, V.RULE_A2), "saturated", (key, b))
                    self.assertEqual(lab, V.UNINFORMATIVE, (key, b))

    def test_the_a2_boundary_row_of_the_seventh_pair_is_informative_but_undefined(self):
        c = self.label(self.SEVENTH, V.RULE_A2)[1]["20.0"][0]       # 4 and 115 of 230: max attainable ratio exactly 2, expected 2.0 so the ratio is undefined
        self.assertFalse(S.is_low_power(c))
        self.assertIsNone(c["ratio"])


if __name__ == "__main__":
    unittest.main()
