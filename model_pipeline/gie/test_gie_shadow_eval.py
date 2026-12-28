import unittest
import numpy as np
from model_pipeline.gie import bench as B
from model_pipeline.gie import shadow_eval as E


class Rec:
    def __init__(self, v, o=None):
        self.values, self.observed = list(v), list(o) if o is not None else [True] * len(v)


class Row:
    def __init__(self, v, label="benign", family="x", scen="s", o=None):
        self.record, self.label, self.trusted, self.family, self.scenario_id = Rec(v, o), label, True, family, scen


def cand_from(X):
    M = np.ones_like(X, dtype=bool)
    m = B.FeatureCalibratedZ().fit(X, M)
    return {"kind": "ghost.shadow_candidate.v1", "med": m.med.tolist(), "scale": m.scale.tolist(), "usable": [bool(u) for u in m.usable],
            "ref": m.ref.tolist(), "threshold": 3.0, "model_id": "fcz-test"}, m


class Eval(unittest.TestCase):
    def test_scores_equal_the_trained_model_and_unobserved_is_unavailable_not_zero(self):
        rng = np.random.default_rng(1)
        X = rng.normal(10, 2, (200, 6))
        cand, m = cand_from(X)
        rows = [Row(x) for x in X[:20]]
        s = E.score_rows(cand, rows)
        np.testing.assert_allclose(s, m.score(X[:20], np.ones((20, 6), bool)))
        none = Row([50] * 6, o=[False] * 6)
        self.assertTrue(np.isnan(E.score_rows(cand, [none])[0]))

    def test_attack_windows_are_flagged_per_scenario_and_benign_far_from_the_limit_is_not(self):
        rng = np.random.default_rng(2)
        X = rng.normal(10, 2, (300, 6))
        cand, _ = cand_from(X)
        rows = [Row(x, "benign", "baseline") for x in X[:100]]
        rows += [Row([10, 10, 10, 10, 10, 400], "malicious", "atk", "ransom") for _ in range(5)]
        rows += [Row([10] * 6, "malicious", "atk", "quiet") for _ in range(4)]
        r = E.evaluate(cand, rows)
        self.assertEqual(r["attacks"]["ransom"]["flagged"], 5)
        self.assertEqual(r["attacks"]["quiet"]["flagged"], 0)
        self.assertEqual(r["attack_scenarios_with_any_flag"], 1)
        self.assertEqual(r["benign_heldout"]["windows"], 20)          # every fifth block of 10 of the 100 baseline windows
        self.assertEqual(r["benign_heldout"]["flagged"], 0)


if __name__ == "__main__":
    unittest.main()
