import math
import unittest

import numpy as np

from model_pipeline.gie.m41d import stats as S


def data():
    rng = np.random.default_rng(1)
    labels, groups, a, b = [], [], [], []
    for r in range(12):
        atk = r % 2 == 0
        for k in range(5):
            labels.append(atk)
            groups.append("r%d" % r)
            a.append(rng.normal(1.0 if atk else 0.0, 1.0))
            b.append(rng.normal(0.0, 1.0))
    return a, b, labels, groups


class Stats(unittest.TestCase):
    def test_auroc_known_values_and_nan_is_excluded(self):
        self.assertEqual(S.auroc([0.1, 0.9, 0.2, 0.8], [0, 1, 0, 1]), 1.0)
        self.assertEqual(S.auroc([0.9, 0.1, 0.8, 0.2], [0, 1, 0, 1]), 0.0)
        self.assertEqual(S.auroc([float("nan"), 0.9, 0.2, 0.8], [0, 1, 0, 1]), 1.0)       # the unscorable window leaves the metric, it is not a 0
        self.assertIsNone(S.auroc([0.1, 0.2], [0, 0]))

    def test_identical_scorers_have_zero_difference_and_a_straddling_interval(self):
        a, _, y, g = data()
        d = S.paired_diff([a], [a], y, g, 200, 0)
        self.assertEqual(d["mean_diff"], 0.0)
        self.assertLessEqual(d["ci95"][0], 0.0)
        self.assertGreaterEqual(d["ci95"][1], 0.0)

    def test_better_scorer_has_positive_difference_and_it_is_run_level_and_reproducible(self):
        a, b, y, g = data()
        d1, d2 = S.paired_diff([a], [b], y, g, 300, 5), S.paired_diff([a], [b], y, g, 300, 5)
        self.assertEqual(d1, d2)
        self.assertGreater(d1["mean_diff"], 0.1)
        self.assertGreater(d1["ci983"][1] - d1["ci983"][0], d1["ci95"][1] - d1["ci95"][0])       # 98.3 % is wider than 95 %

    def test_seed_lists_are_averaged(self):
        a, b, y, g = data()
        both = S.paired_diff([a], [b, b], y, g, 100, 0)
        single = S.paired_diff([a], [b], y, g, 100, 0)
        self.assertEqual(both["mean_diff"], single["mean_diff"])

    def test_nan_windows_are_counted_not_scored_as_benign(self):
        a, b, y, g = data()
        c = list(a)
        for i in range(len(c)):
            if not y[i]:
                c[i] = float("nan")                     # every benign window unscorable
        d = S.paired_diff([c], [b], y, g, 50, 0)
        self.assertEqual(d["nan_windows_a"], sum(1 for v in y if not v))
        self.assertIsNone(d["auroc_a"])                 # nothing to rank against: no value, certainly not a perfect score from reading NaN as benign

    def test_wilson_spearman_ranks_quantiles(self):
        self.assertEqual(S.wilson(4, 4)[1], 1.0)
        self.assertAlmostEqual(S.wilson(0, 4)[1], 0.49, 2)
        self.assertEqual(list(S.ranks([3, 1, 1, 2])), [4.0, 1.5, 1.5, 3.0])
        self.assertEqual(S.spearman([1, 2, 3, 4], [2, 4, 6, 8]), 1.0)
        self.assertEqual(S.spearman([1, 2, 3, 4], [4, 3, 2, 1]), -1.0)
        self.assertIsNone(S.spearman([1, 1, 1], [1, 2, 3]))
        self.assertEqual(S.quantiles([1, 2, 3, float("nan")])["0.5"], 2.0)


if __name__ == "__main__":
    unittest.main()
