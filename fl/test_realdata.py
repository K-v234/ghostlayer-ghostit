"""Real-data run on a synthetic telemetry stand-in, real PostgreSQL. GHOST_PG_DSN=.../ghostit_test PYTHONPATH=db python -m unittest fl.test_realdata"""
import os
import sys
import unittest

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "db")]
from fl import features, realdata   # noqa: E402


def fake(n=400, seed=0):
    r = np.random.default_rng(seed)
    A = r.normal(size=(3, features.DIM))
    X = r.normal(size=(n, 3)) @ A + 0.05 * r.normal(size=(n, features.DIM))
    flagged = np.zeros(n, bool)
    flagged[-40::2] = True                                    # flagged windows sit in the test period, off-manifold
    X[flagged] = r.normal(size=(flagged.sum(), features.DIM)) * X.std(0) + X.mean(0)   # same scale, off the benign manifold
    return np.arange(n) + 1000, X, flagged


class Real(unittest.TestCase):
    def test_split_is_time_ordered_and_trains_on_benign_only(self):
        ids, X, fl = fake()
        sh = np.random.default_rng(1).permutation(len(ids))
        ref, blocks, Xt, ft = realdata.split(ids[sh], X[sh], fl[sh], clients=4)
        self.assertEqual(len(blocks), 4)
        self.assertGreater(ft.sum(), 0)
        trained = np.vstack([ref] + blocks)
        self.assertEqual(len(trained) + len(Xt), len(X) - int(fl[: int(len(X) * .75)].sum()))
        flagged_rows = {tuple(r) for r in X[fl]}
        self.assertFalse(any(tuple(r) in flagged_rows for r in trained))

    def test_not_enough_data_is_refused(self):
        ids, X, fl = fake(60)
        with self.assertRaises(ValueError):
            realdata.split(ids, X, np.zeros(len(X), bool))

    def test_full_run_improves_over_untrained_and_reports_plan(self):
        out = realdata.run(lambda: fake(), clients=4, rounds=6, log=lambda *a: None)
        self.assertGreater(out["federated"], out["untrained"] + 0.1)
        self.assertEqual(len(out["curve"]), 6)
        self.assertIsNone(out["central_dp_needs"])            # 4 clients is far too few for central DP

    def test_labels_cover_overlapping_windows_with_margin(self):
        ids = np.arange(100, 110)                                # windows of 2 s: [200,202) ... [218,220)
        fl, ph = realdata.label_windows(ids, [("scan", 206, 210)], 2, (1, 3))
        self.assertEqual([i for i, f in zip(ids, fl) if f], [102, 103, 104, 105, 106])
        self.assertEqual(set(ph[fl]), {"scan"})
        self.assertFalse(fl[0] or fl[-1])

    def test_labelled_split_keeps_every_attack_window_out_of_training(self):
        ids, X, fl = fake()
        ph = np.array([""] * len(ids), dtype=object); ph[fl] = "scan"
        ref, blocks, Xt, ft, pt = realdata.split_labelled(ids, X, fl, ph, clients=4)
        self.assertEqual(int(ft.sum()), int(fl.sum()))
        self.assertEqual(set(pt[ft]), {"scan"})
        trained = {tuple(r) for r in np.vstack([ref] + blocks)}
        self.assertFalse(any(tuple(r) in trained for r in X[fl]))
        self.assertGreater((~ft).sum(), 0)

    def test_labelled_run_reports_per_phase_auroc(self):
        ids, X, fl = fake()
        ph = np.array([""] * len(ids), dtype=object); ph[fl] = "scan"
        out = realdata.run(lambda: (ids, X, fl, ph), clients=4, rounds=3, log=lambda *a: None)
        self.assertEqual(set(out["phases_federated"]), {"scan"})
        self.assertTrue(0.0 <= out["phases_federated"]["scan"] <= 1.0)


if __name__ == "__main__":
    unittest.main()
