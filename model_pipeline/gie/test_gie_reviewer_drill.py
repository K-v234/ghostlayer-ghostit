import unittest
from model_pipeline.gie import reviewer_drill as R


class Drill(unittest.TestCase):
    def setUp(self):
        self.s = {x["scenario"]: x for x in R.run()["scenarios"]}

    def test_marked_simulated_no_claims(self):
        r = R.run(); self.assertFalse(r["claims_allowed"]); self.assertEqual(r["note"], "MECHANICS ONLY")

    def test_control_and_dominant_reviewer_cases(self):
        self.assertEqual(self.s["honest two reviewers (control)"]["wrong_labels"], 0)
        self.assertTrue(self.s["one hostile reviewer alone"]["stopped"])
        self.assertTrue(self.s["hostile reviewer with 80% share, one honest"]["stopped"])

    def test_known_gap_is_pinned(self):
        # KNOWN GAP (see docs/intelligence/REVIEWER_DRILL.md): a hostile reviewer at or under the 60% share cap, or two who collude, is NOT stopped by feedback.py alone.
        # When a guard is added that stops these, this test should fail and be updated on purpose.
        for k in ("hostile reviewer with 50% share, one honest", "hostile reviewer with 30% share, two honest", "two colluding hostile reviewers, one honest"):
            self.assertFalse(self.s[k]["stopped"], k); self.assertGreater(self.s[k]["attacks_labelled_benign"], 0)


if __name__ == "__main__":
    unittest.main()
