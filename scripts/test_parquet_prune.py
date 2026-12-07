import datetime
import os
import tempfile
import unittest

import parquet_prune as pp

TODAY = datetime.date(2026, 12, 7)


def mk(root, *parts, size=10):
    d = os.path.join(root, *parts)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "a.parquet"), "wb") as f:
        f.write(b"x" * size)
    return d


class PruneTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.root = self.t.name
        for day in ("2026/11/29", "2026/11/30", "2026/12/06", "2026/12/07"):
            mk(self.root, *day.split("/"))
        mk(self.root, "alerts", "2026", "11", "01")
        mk(self.root, "tmp", "2026", "11", "01")

    def tearDown(self):
        self.t.cleanup()

    def test_dry_run_deletes_nothing(self):
        chosen, total = pp.prune(self.root, 7, apply=False, today=TODAY, out=lambda s: None)
        self.assertEqual([str(d) for d, _ in chosen], ["2026-11-29"])
        self.assertEqual(total, 10)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "2026", "11", "29")))

    def test_apply_deletes_only_older_days_and_keeps_the_boundary(self):
        pp.prune(self.root, 7, apply=True, today=TODAY, out=lambda s: None)
        self.assertFalse(os.path.exists(os.path.join(self.root, "2026", "11", "29")))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "2026", "11", "30")))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "2026", "12", "07")))

    def test_alerts_and_other_folders_are_never_touched(self):
        pp.prune(self.root, 2, apply=True, today=TODAY, out=lambda s: None)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "alerts", "2026", "11", "01")))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "tmp", "2026", "11", "01")))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "2026", "12", "07")))

    def test_too_few_days_is_refused(self):
        with self.assertRaises(ValueError):
            pp.prune(self.root, 1, apply=True, today=TODAY, out=lambda s: None)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "2026", "11", "29")))

    def test_symlinked_day_is_skipped_and_empty_parents_are_removed(self):
        outside = tempfile.TemporaryDirectory()
        mk(outside.name, "keep")
        os.makedirs(os.path.join(self.root, "2025", "01"))
        os.symlink(outside.name, os.path.join(self.root, "2025", "01", "05"))
        mk(self.root, "2026", "10", "01")
        pp.prune(self.root, 7, apply=True, today=TODAY, out=lambda s: None)
        self.assertTrue(os.path.isdir(os.path.join(outside.name, "keep")))
        self.assertTrue(os.path.islink(os.path.join(self.root, "2025", "01", "05")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "2026", "10")))
        outside.cleanup()


if __name__ == "__main__":
    unittest.main()
