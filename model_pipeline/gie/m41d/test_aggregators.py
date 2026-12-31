import unittest

from model_pipeline.gie.m41d import aggregators as AG

C = AG.Cell


def cells(*spec):
    """(z, warm, observed, informative)"""
    return [C(z, w, o, i) for z, w, o, i in spec]


class Aggregators(unittest.TestCase):
    def test_a_is_clipped_at_three(self):
        self.assertEqual(AG.a_of(0.0), 0.0)
        self.assertAlmostEqual(AG.a_of(1.5), 0.5)
        self.assertEqual(AG.a_of(30.0), 1.0)

    def test_live_mean_counts_every_warmed_feature_and_zero_when_none(self):
        cs = cells((3.0, True, True, True), (0.0, True, False, False), (9.0, False, True, True))
        self.assertAlmostEqual(AG.live_mean(cs), 0.5)                 # (1.0 + 0.0) / 2: the unobserved warmed cell dilutes, the cold one is not counted
        self.assertEqual(AG.live_mean(cells((5.0, False, True, True))), 0.0)

    def test_masked_leaves_out_unobserved_and_uninformative_but_keeps_first_nonzero(self):
        cs = cells((3.0, True, True, True), (0.0, True, False, False), (0.0, True, True, False), (6.0, True, True, True))
        self.assertAlmostEqual(AG.masked(cs), 1.0)                     # only the two observed informative cells: (1 + 1) / 2
        self.assertAlmostEqual(AG.live_mean(cs), 0.5)                  # the live mean is diluted by the same cells
        self.assertAlmostEqual(AG.masked(cells((1.5, True, True, True), (0.0, True, True, False))), 0.5)

    def test_masked_equals_live_mean_when_everything_is_observed_and_informative(self):
        cs = cells((1.5, True, True, True), (3.0, True, True, True), (0.3, True, True, True))
        self.assertAlmostEqual(AG.masked(cs), AG.live_mean(cs))

    def test_max_and_top3(self):
        cs = cells((0.3, True, True, True), (3.0, True, True, True), (1.5, True, True, True), (0.9, True, True, True), (9.0, True, False, True), (9.0, False, True, True))
        self.assertAlmostEqual(AG.max_z(cs), 1.0)                      # the unobserved and the cold 9.0 do not count
        self.assertAlmostEqual(AG.top3(cs), (1.0 + 0.5 + 0.3) / 3)
        self.assertAlmostEqual(AG.top3(cells((3.0, True, True, True), (0.0, True, True, False))), 0.5)   # fewer than three: mean of those available

    def test_unscorable_is_none_never_zero(self):
        none = cells((9.0, False, True, True), (9.0, True, False, True))
        for f in (AG.masked, AG.max_z, AG.top3):
            self.assertIsNone(f(none))
        self.assertIsNone(AG.masked(cells((0.0, True, True, False))))
        self.assertIsNone(AG.masked([]))

    def test_candidate_list_is_the_frozen_three(self):
        self.assertEqual(AG.CANDIDATES, ("masked", "max_z", "top3"))
        self.assertEqual((AG.TOP_K, AG.CLIP), (3, 3.0))
        self.assertEqual(set(AG.FUNCS), set(AG.CANDIDATES))


if __name__ == "__main__":
    unittest.main()
