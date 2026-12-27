"""WI-DE-03. No database. Run: PYTHONPATH=. python3 gcrf/test_rates.py"""
import glob, os, re, sys, unittest
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from gcrf import rates  # noqa: E402


class Rates(unittest.TestCase):
    def test_known_wilson_values(self):
        lo, hi = rates.wilson(4, 5)
        self.assertAlmostEqual(lo, 0.376, places=2)
        self.assertAlmostEqual(hi, 0.964, places=2)
        lo, hi = rates.wilson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.278, places=2)
        lo, hi = rates.wilson(95, 100)
        self.assertAlmostEqual(lo, 0.888, places=2)
        self.assertAlmostEqual(hi, 0.978, places=2)

    def test_no_cases_gives_no_percentage(self):
        self.assertIsNone(rates.wilson(0, 0))
        self.assertIsNone(rates.rate(0, 0)["rate"])
        self.assertEqual(rates.fmt(0, 0, "cases"), "no cases yet")
        self.assertNotIn("%", rates.fmt(0, 0))

    def test_text_always_has_the_counts_and_the_interval(self):
        t = rates.fmt(4, 5, "verdicts")
        self.assertIn("4 of 5 verdicts", t)
        self.assertIn("interval", t)
        self.assertEqual(t, "4 of 5 verdicts (80%, 95% interval 38-96%)")

    def test_k_above_n_is_refused(self):
        with self.assertRaises(ValueError):
            rates.wilson(6, 5)

    def test_small_samples_are_visibly_wide(self):
        lo, hi = rates.wilson(5, 5)
        self.assertLess(lo, 0.6)           # 5 of 5 is not '100% accurate'
        self.assertEqual(hi, 1.0)


class SmallShare(unittest.TestCase):
    def test_small_share_is_not_printed_as_zero(self):
        t = rates.fmt(1, 1157, "incidents")
        self.assertNotIn("0-0%", t); self.assertIn("0.1%", t)
        self.assertIn("8%", rates.fmt(3, 40))            # larger shares keep whole numbers


class NoBarePercentages(unittest.TestCase):
    # Operator-facing percent formats are allowed only here, each with the reason. Add a new one by using gcrf.rates.fmt instead.
    ALLOWED = {
        "gcrf/explain.py": "formats the incident's own confidence SCORE (a model output, not a measured rate over cases)",
    }

    def test_no_new_percent_format_in_gcrf(self):
        bad = []
        for f in glob.glob(os.path.join(ROOT, "gcrf", "*.py")):
            rel = os.path.relpath(f, ROOT).replace(os.sep, "/")
            if os.path.basename(f).startswith("test_") or rel == "gcrf/rates.py" or rel in self.ALLOWED:
                continue
            with open(f, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if re.search(r"%d%%|%\.\d?f%%|round\(\s*100\s*\*", line):
                        bad.append("%s:%d %s" % (rel, n, line.strip()[:90]))
        self.assertEqual(bad, [], "a percentage without its counts: use gcrf.rates.fmt")


if __name__ == "__main__":
    unittest.main()
