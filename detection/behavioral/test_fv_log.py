import json
import os
import tempfile
import unittest

D = tempfile.mkdtemp()
P = os.path.join(D, "v.jsonl")
os.environ["GHOST_FV_LOG"] = P
os.environ["GHOST_FV_LOG_MAX_MB"] = "0.002"
from detection.behavioral.features import BEHAVIORAL_FEATURES
from detection.behavioral.isolation_forest import GhostIsolationForest


class FvLog(unittest.TestCase):
    def test_lines_have_17_features_in_order(self):
        f = GhostIsolationForest()
        f._log_vector({BEHAVIORAL_FEATURES[0]: 2.5, BEHAVIORAL_FEATURES[3]: 7})
        rec = json.loads(open(P).readlines()[-1])
        self.assertEqual(len(rec["v"]), 17)
        self.assertEqual((rec["v"][0], rec["v"][3], rec["v"][1]), (2.5, 7.0, 0.0))

    def test_file_is_bounded_by_rotation(self):
        f = GhostIsolationForest()
        for _ in range(200):
            f._log_vector({})
        self.assertTrue(os.path.exists(P + ".1"))
        self.assertLess(os.path.getsize(P), 2 * 2097 + 400)

    def test_unwritable_path_never_raises(self):
        os.environ["GHOST_FV_LOG"] = "/proc/nope/x.jsonl"
        try:
            GhostIsolationForest()._log_vector({})
        finally:
            os.environ["GHOST_FV_LOG"] = P

    def test_off_without_the_variable(self):
        del os.environ["GHOST_FV_LOG"]
        try:
            n = os.path.getsize(P)
            GhostIsolationForest()._log_vector({})
            self.assertEqual(os.path.getsize(P), n)
        finally:
            os.environ["GHOST_FV_LOG"] = P


if __name__ == "__main__":
    unittest.main()
