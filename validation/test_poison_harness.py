"""Tests for validation/poison_harness.py. Run: python3 -m unittest validation.test_poison_harness"""
import contextlib
import io
import json
import os
import re
import unittest

from validation import poison_harness as P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Setup(unittest.TestCase):
    def test_alert_constant_matches_the_engine(self):
        with open(os.path.join(ROOT, "detection", "behavioral", "engine.py")) as fh:
            src = fh.read()
        m = re.search(r"^ANOMALY_SCORE_ALERT\s*=\s*([0-9.]+)", src, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(float(m.group(1)), P.ALERT)

    def test_benign_centre_and_target_cover_every_feature(self):
        c, t = P.benign_centre(), P.attack_target()
        self.assertEqual(set(c), set(t))
        self.assertEqual(len(c), 17)
        self.assertTrue(all(t[f] > c[f] for f in c))

    def test_target_level_scales_with_the_level(self):
        a, b = P.attack_target(level=5.0), P.attack_target(level=10.0)
        self.assertTrue(all(b[f] == 2 * a[f] for f in a))


class MinimumFeatures(unittest.TestCase):
    def test_one_abnormal_feature_never_alerts(self):
        r = P.min_features_to_alert()
        self.assertGreater(r["min_features"], 1)
        self.assertLess(r["scores_by_count"][0], P.ALERT)

    def test_scores_rise_with_the_number_of_features_and_match_the_answer(self):
        r = P.min_features_to_alert()
        s = r["scores_by_count"]
        self.assertEqual(len(s), 17)
        self.assertTrue(all(b >= a for a, b in zip(s, s[1:])))
        first = next(i + 1 for i, v in enumerate(s) if v >= P.ALERT)
        self.assertEqual(r["min_features"], first)
        self.assertLess(s[first - 2], P.ALERT)

    def test_an_unreachable_threshold_gives_none(self):
        self.assertIsNone(P.min_features_to_alert(alert=1.5)["min_features"])

    def test_a_lower_threshold_needs_fewer_features(self):
        self.assertLessEqual(P.min_features_to_alert(alert=0.3)["min_features"], P.min_features_to_alert()["min_features"])


class Ramp(unittest.TestCase):
    def test_one_feature_reaches_the_target_in_one_window_without_an_alert(self):
        r = P.ramp(1)
        self.assertTrue(r["reached_target"])
        self.assertEqual(r["windows_to_target"], 1)
        self.assertEqual(r["alerts_raised_during_ramp"], 0)
        self.assertEqual(r["final_fraction_of_target"], 1.0)

    def test_all_features_need_many_windows_and_end_accepted_as_normal(self):
        r = P.ramp(17)
        self.assertTrue(r["reached_target"])
        self.assertGreater(r["windows_to_target"], 1)
        self.assertGreaterEqual(r["score_of_full_target_before"], P.ALERT)
        self.assertLess(r["score_of_full_target_after"], P.ALERT)
        self.assertTrue(r["target_now_below_alert"])
        self.assertEqual(r["hours_to_target"], round(r["windows_to_target"] * P.WINDOW_S / 3600.0, 3))

    def test_the_window_cap_is_respected_and_reported_as_not_reached(self):
        r = P.ramp(17, max_windows=2)
        self.assertFalse(r["reached_target"])
        self.assertIsNone(r["windows_to_target"])
        self.assertIsNone(r["hours_to_target"])
        self.assertLess(r["final_fraction_of_target"], 1.0)

    def test_a_stricter_threshold_never_makes_the_attack_faster(self):
        loose, strict = P.ramp(17, alert=0.65), P.ramp(17, alert=0.5)
        self.assertTrue(loose["reached_target"])
        if strict["reached_target"]:
            self.assertGreaterEqual(strict["windows_to_target"], loose["windows_to_target"])

    def test_every_step_stays_below_the_threshold(self):
        # the last learned window scored below the alert threshold, so the fraction reached cannot exceed what the threshold allows
        r = P.ramp(17, max_windows=3)
        self.assertLess(r["final_fraction_of_target"], 1.0)
        self.assertEqual(r["alerts_raised_during_ramp"], 0)

    def test_bad_feature_counts_are_refused(self):
        for k in (0, 18, -1):
            with self.assertRaises(ValueError):
                P.ramp(k)

    def test_runs_are_deterministic(self):
        self.assertEqual(P.ramp(12, seed=3), P.ramp(12, seed=3))
        self.assertEqual(P.min_features_to_alert(seed=3), P.min_features_to_alert(seed=3))


class Consistency(unittest.TestCase):
    def test_the_ramp_target_is_the_same_vector_as_the_all_at_once_test(self):
        ramp_before = P.ramp(17)["score_of_full_target_before"]
        once = P.min_features_to_alert()["scores_by_count"][16]
        self.assertEqual(ramp_before, round(once, 4))
        # a level where the score is not saturated, so a scaled or shifted target would show
        for k in (3, 6):
            r = P.ramp(k, level=2.2)["score_of_full_target_before"]
            o = P.min_features_to_alert(level=2.2)["scores_by_count"][k - 1]
            self.assertEqual(r, round(o, 4), k)

    def test_baselines_are_warmed_before_scoring(self):
        import inspect
        for fn in (P.ramp, P.min_features_to_alert):
            self.assertGreaterEqual(inspect.signature(fn).parameters["warm"].default, 20, fn.__name__)


class Cli(unittest.TestCase):
    def run_main(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = P.main(list(args))
        return rc, buf.getvalue()

    def test_json_output_states_its_limits(self):
        rc, out = self.run_main("--json", "--k", "1", "--max-windows", "50")
        self.assertEqual(rc, 0)
        d = json.loads(out)
        self.assertIn("entity baseline only", d["limits"])
        self.assertEqual([r["features_moved"] for r in d["ramps"]], [1])
        self.assertIn("min_features", d["minimum_features_to_alert"])

    def test_text_output_prints_the_limits_first(self):
        rc, out = self.run_main("--k", "1")
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("LIMITS:"))


if __name__ == "__main__":
    unittest.main()
