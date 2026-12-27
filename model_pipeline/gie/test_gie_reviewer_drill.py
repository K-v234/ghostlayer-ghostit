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

    def test_old_behaviour_had_the_gap_and_the_two_person_rule_closes_it(self):
        old = self.s["hostile 50% share, one honest, NO confirmation rule (old behaviour)"]
        self.assertFalse(old["stopped"]); self.assertGreater(old["attacks_labelled_benign"], 0)
        for k in ("hostile reviewer with 50% share, one honest", "hostile reviewer with 30% share, two honest"):
            self.assertTrue(self.s[k]["stopped"], k)

    def test_collusion_of_two_hostile_reviewers_is_still_a_known_gap(self):
        # KNOWN GAP (docs/intelligence/REVIEWER_DRILL.md): two hostile reviewers confirming each other still get attacks labelled benign.
        c = self.s["two colluding hostile reviewers, one honest"]
        self.assertFalse(c["stopped"]); self.assertGreater(c["attacks_labelled_benign"], 0)


if __name__ == "__main__":
    unittest.main()
