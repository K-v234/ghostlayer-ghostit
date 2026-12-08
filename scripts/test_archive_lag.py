import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import archive_replicate as ar  # noqa: E402

HOUR = "2026/12/07/10"


class Lag(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.state = tempfile.mkdtemp()
        self.now = time.time()
        self.folder = os.path.join(self.root, HOUR)
        os.makedirs(self.folder)

    def put(self, name, age_h):
        p = os.path.join(self.folder, name)
        open(p, "wb").write(b"x")
        t = self.now - age_h * 3600
        os.utime(p, (t, t))

    def marker(self, files):
        p = os.path.join(self.state, HOUR + ".json")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        json.dump({"files": files}, open(p, "w"))

    def rep(self, thr=3.0):
        return ar.lag_report(self.root, self.state, self.now, thr)

    def test_old_unreplicated_folder_alerts(self):
        self.put("a.parquet", 5)
        r = self.rep()
        self.assertEqual((r["pending"], r["alert"], r["oldest"]), (1, True, HOUR))
        self.assertAlmostEqual(r["oldest_hours"], 5.0, places=1)

    def test_replicated_folder_is_not_pending(self):
        self.put("a.parquet", 5)
        self.marker(1)
        self.assertEqual((self.rep()["pending"], self.rep()["alert"]), (0, False))

    def test_marker_with_a_different_file_count_is_still_pending(self):
        self.put("a.parquet", 5)
        self.put("b.parquet", 5)
        self.marker(1)
        self.assertEqual(self.rep()["pending"], 1)

    def test_open_or_tmp_folders_are_ignored(self):
        self.put("a.parquet", 0.1)
        self.assertEqual(self.rep()["pending"], 0)
        self.put("b.parquet", 5)
        self.put("c.parquet.tmp", 5)
        self.assertEqual(self.rep()["pending"], 0)

    def test_recently_closed_folder_is_pending_but_not_an_alert(self):
        self.put("a.parquet", 1)
        r = self.rep()
        self.assertEqual((r["pending"], r["alert"]), (1, False))

    def test_nothing_to_do_is_quiet(self):
        r = self.rep()
        self.assertEqual((r["pending"], r["oldest"], r["alert"]), (0, None, False))


if __name__ == "__main__":
    unittest.main()
