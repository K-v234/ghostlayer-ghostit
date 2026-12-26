import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recommendation as R


class Recommend(unittest.TestCase):
    def test_floor_and_pillars(self):
        self.assertEqual(R.recommend("pid:1", 74, ["a", "b"])["decision"], "no_recommendation")
        self.assertEqual(R.recommend("pid:1", 99, ["a"])["decision"], "no_recommendation")

    def test_tiers_follow_the_old_ladder(self):
        for score, tier in ((75, 1), (84, 1), (85, 2), (94, 2), (95, 3), (100, 3)):
            self.assertEqual(R.recommend("pid:1", score, ["a", "b"])["tier"], tier, score)

    def test_it_never_acts_and_always_needs_a_human(self):
        with mock.patch("os.kill") as k, mock.patch("subprocess.run") as r:
            out = R.recommend("pid:1", 99, ["a", "b"], "x")
        k.assert_not_called(); r.assert_not_called()
        self.assertIs(out["requires_human_approval"], True)
        self.assertIs(out["actions_enabled"], False)

    def test_the_module_has_no_way_to_act(self):
        src = open(R.__file__).read()
        for bad in ("os.kill", "subprocess", "duckdb", "ACTIONS_ENABLED =", "signal"):
            self.assertNotIn(bad, src.replace("never signals a process", "").replace('"actions_enabled"', ""), bad)


if __name__ == "__main__":
    unittest.main()
