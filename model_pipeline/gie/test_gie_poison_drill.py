import unittest
from model_pipeline.gie import poison_drill as P


class Drill(unittest.TestCase):
    def test_marked_synthetic_and_no_claims(self):
        r = P.run(seed=7, n=600, fractions=(0.0, 0.2))
        self.assertFalse(r["claims_allowed"]); self.assertEqual(r["data"], "synthetic"); self.assertEqual(r["note"], "MECHANICS ONLY")

    def test_poisoning_costs_detection_and_is_deterministic(self):
        a = P.run(seed=7, n=600, fractions=(0.0, 0.2)); b = P.run(seed=7, n=600, fractions=(0.0, 0.2))
        self.assertEqual(a, b)
        for m in ("robust_zscore", "feature_calibrated_z"):
            lost = [r["recall_lost"] for r in a["results"] if r["model"] == m and r["poison_fraction"] == 0.2][0]
            self.assertGreater(lost, 0.2)

    def test_text_renders(self):
        self.assertIn("MECHANICS ONLY", P.text(P.run(n=300, fractions=(0.0, 0.1))))


if __name__ == "__main__":
    unittest.main()
