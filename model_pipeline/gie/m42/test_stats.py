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


if __name__ == "__main__":
    unittest.main()
