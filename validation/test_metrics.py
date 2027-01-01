import math, unittest

from validation import metrics as M
from validation.metrics import AttackRun as R, BenignWindow as W, Ratio


class Intervals(unittest.TestCase):
    def test_wilson_known_values(self):
        lo, hi = M.wilson(8, 10)
        self.assertAlmostEqual(lo, 0.4902, 3); self.assertAlmostEqual(hi, 0.9433, 3)
        lo, hi = M.wilson(0, 10)
        self.assertEqual(lo, 0.0); self.assertAlmostEqual(hi, 0.2775, 3)
        lo, hi = M.wilson(10, 10)
        self.assertAlmostEqual(hi, 1.0, 9); self.assertAlmostEqual(lo, 0.7225, 3)

    def test_wilson_no_data_is_none_and_bad_input_refused(self):
        self.assertIsNone(M.wilson(0, 0))
        for a in ((-1, 5), (6, 5), (1, -1)):
            with self.assertRaises(ValueError):
                M.wilson(*a)
        for a in ((True, 5), (1.0, 5), (1, 5.0)):
            with self.assertRaises(TypeError):
                M.wilson(*a)

    def test_garwood_known_values(self):
        lo, hi = M.garwood(0, 1.0)
        self.assertEqual(lo, 0.0); self.assertAlmostEqual(hi, 3.689, 2)
        lo, hi = M.garwood(5, 1.0)
        self.assertAlmostEqual(lo, 1.623, 2); self.assertAlmostEqual(hi, 11.668, 2)
        lo, hi = M.garwood(5, 10.0)                       # scales with exposure
        self.assertAlmostEqual(hi, 1.1668, 3)

    def test_garwood_refuses_bad_arguments(self):
        for a in ((-1, 1.0), (1, 0.0), (1, -2.0)):
            with self.assertRaises(ValueError):
                M.garwood(*a)


class Recall(unittest.TestCase):
    def runs(self):
        return [R("a", "s1", "linux", M.DETECTED), R("b", "s1", "linux", M.MISSED), R("c", "s2", "windows", M.DETECTED),
                R("d", "s2", "windows", M.UNKNOWN)]

    def test_unknown_is_neither_hit_nor_miss_and_marks_provisional(self):
        out = M.run_recall(self.runs())
        self.assertEqual((out["hits"], out["n"], out["unknown"], out["runs_total"]), (2, 3, 1, 4))
        self.assertTrue(out["provisional"])
        self.assertAlmostEqual(out["value"], 2 / 3)

    def test_all_known_is_not_provisional_and_empty_is_none(self):
        self.assertFalse(M.run_recall([R("a", "s", "linux", M.DETECTED)])["provisional"])
        e = M.run_recall([])
        self.assertIsNone(e["value"]); self.assertIsNone(e["ci95"])
        only_unknown = M.run_recall([R("a", "s", "linux", M.UNKNOWN)])
        self.assertIsNone(only_unknown["value"])

    def test_duplicate_run_ids_refused(self):
        with self.assertRaises(ValueError):
            M.run_recall([R("a", "s", "linux", M.DETECTED), R("a", "s", "linux", M.MISSED)])

    def test_invalid_verdict_and_empty_id(self):
        with self.assertRaises(ValueError):
            R("a", "s", "linux", "maybe")
        with self.assertRaises(ValueError):
            R("", "s", "linux", M.DETECTED)

    def test_grouping(self):
        g = M.recall_by(self.runs(), "scenario")
        self.assertEqual(sorted(g), ["s1", "s2"])
        self.assertEqual((g["s1"]["hits"], g["s1"]["n"]), (1, 2))
        self.assertEqual((g["s2"]["hits"], g["s2"]["n"], g["s2"]["unknown"]), (1, 1, 1))
        self.assertEqual(sorted(M.recall_by(self.runs(), "platform")), ["linux", "windows"])
        with self.assertRaises(ValueError):
            M.recall_by(self.runs(), "verdict")


class FalseIncidents(unittest.TestCase):
    def test_rate_and_exclusion_of_incomplete_telemetry(self):
        ws = [W("e1", 2.0, 1), W("e2", 3.0, 1), W("e3", 10.0, 0, telemetry_complete=False)]
        out = M.false_incident_rate(ws)
        self.assertEqual((out["false_incidents"], out["endpoint_days"], out["endpoints"]), (2, 5.0, 2))
        self.assertAlmostEqual(out["rate_per_endpoint_day"], 0.4)
        self.assertEqual(out["windows_excluded_incomplete_telemetry"], 1)
        self.assertLess(out["ci95"][0], 0.4); self.assertGreater(out["ci95"][1], 0.4)

    def test_no_usable_windows_gives_none_not_zero(self):
        out = M.false_incident_rate([W("e", 5.0, 0, telemetry_complete=False)])
        self.assertIsNone(out["rate_per_endpoint_day"]); self.assertIsNone(out["ci95"])
        self.assertIsNone(M.false_incident_rate([])["rate_per_endpoint_day"])

    def test_zero_false_incidents_still_has_an_upper_bound(self):
        out = M.false_incident_rate([W("e", 30.0, 0)])
        self.assertEqual(out["rate_per_endpoint_day"], 0.0)
        self.assertAlmostEqual(out["ci95"][1], 3.689 / 30.0, 2)

    def test_window_validation(self):
        for bad in (dict(days=0, false_incidents=0), dict(days=-1, false_incidents=0), dict(days=float("nan"), false_incidents=0),
                    dict(days=1, false_incidents=-1), dict(days=1, false_incidents=True), dict(days=True, false_incidents=0)):
            with self.assertRaises(ValueError):
                W("e", **bad)


class Compare(unittest.TestCase):
    def test_improved_only_when_whole_interval_clears_baseline(self):
        self.assertEqual(M.compare(Ratio(98, 100), Ratio(50, 100), "rules-only")["verdict"], "improved")
        self.assertEqual(M.compare(Ratio(9, 10), Ratio(50, 100), "rules-only")["verdict"], "improved")
        self.assertEqual(M.compare(Ratio(6, 10), Ratio(5, 10), "rules-only")["verdict"], "not_shown")   # CI overlaps
        self.assertEqual(M.compare(Ratio(5, 100), Ratio(50, 100), "rules-only")["verdict"], "worse")

    def test_margin_is_applied(self):
        self.assertEqual(M.compare(Ratio(98, 100), Ratio(90, 100), "b", margin=0.0)["verdict"], "improved")   # lower bound 0.93 > 0.90
        self.assertEqual(M.compare(Ratio(98, 100), Ratio(90, 100), "b", margin=0.05)["verdict"], "not_shown")  # 0.93 < 0.95
        self.assertEqual(M.compare(Ratio(98, 100), Ratio(50, 100), "b", margin=0.6)["verdict"], "not_shown")

    def test_baseline_name_required_and_empty_data(self):
        with self.assertRaises(ValueError):
            M.compare(Ratio(1, 1), Ratio(1, 2), "")
        self.assertEqual(M.compare(Ratio(0, 0), Ratio(1, 2), "b")["verdict"], "no_data")
        self.assertEqual(M.compare(Ratio(1, 2), Ratio(0, 0), "b")["verdict"], "no_data")


class Provenance(unittest.TestCase):
    def test_hashes_are_stable_and_sensitive(self):
        a = M.run_provenance("abc", {"k": 1, "j": 2}, [b"x", b"y"])
        self.assertEqual(a, M.run_provenance("abc", {"j": 2, "k": 1}, [b"x", b"y"]))
        self.assertNotEqual(a["config_sha256"], M.run_provenance("abc", {"k": 2, "j": 2}, [b"x", b"y"])["config_sha256"])
        self.assertNotEqual(a["inputs_sha256"], M.run_provenance("abc", {"k": 1, "j": 2}, [b"y", b"x"])["inputs_sha256"])
        self.assertNotEqual(a["inputs_sha256"], M.run_provenance("abc", {"k": 1, "j": 2}, [b"x"])["inputs_sha256"])
        with self.assertRaises(ValueError):
            M.run_provenance("", {}, [])


if __name__ == "__main__":
    unittest.main()
