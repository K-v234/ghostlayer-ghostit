"""parquet_prune --require-replicated: a day goes only when every hour with data is replicated (stdlib only)."""
import datetime, json, os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parquet_prune as pp

TODAY = datetime.date(2026, 12, 10)


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.root = os.path.join(self.d, "p"); self.state = os.path.join(self.d, "s")
        os.makedirs(self.root); os.makedirs(self.state)
    def tearDown(self): shutil.rmtree(self.d)
    def hour(self, rel, n=2, marker=True, marker_files=None, tmp=False):
        p = os.path.join(self.root, rel); os.makedirs(p)
        for i in range(n): open(os.path.join(p, "f%d.parquet" % i), "wb").write(b"x")
        if tmp: open(os.path.join(p, "g.parquet.tmp"), "wb").write(b"x")
        if marker:
            m = os.path.join(self.state, rel + ".json"); os.makedirs(os.path.dirname(m), exist_ok=True)
            json.dump({"files": n if marker_files is None else marker_files}, open(m, "w"))
    def go(self, apply=True):
        out = []
        chosen, _ = pp.prune(self.root, 3, apply, today=TODAY, out=out.append, state=self.state)
        return [str(d) for d, _ in chosen], out
    def exists(self, rel): return os.path.exists(os.path.join(self.root, rel))

    def test_fully_replicated_day_is_deleted(self):
        self.hour("2026/12/01/10"); self.hour("2026/12/01/11")
        days, _ = self.go()
        self.assertEqual(days, ["2026-12-01"]); self.assertFalse(self.exists("2026/12/01"))

    def test_one_hour_without_marker_keeps_the_whole_day(self):
        self.hour("2026/12/01/10"); self.hour("2026/12/01/11", marker=False)
        days, out = self.go()
        self.assertEqual(days, []); self.assertTrue(self.exists("2026/12/01/11")); self.assertTrue(any("SKIPPED" in l for l in out))

    def test_a_file_that_arrived_after_replication_blocks_the_delete(self):
        self.hour("2026/12/01/10", n=3, marker_files=2)
        self.assertEqual(self.go()[0], []); self.assertTrue(self.exists("2026/12/01/10"))

    def test_a_tmp_file_blocks_the_delete(self):
        self.hour("2026/12/01/10", tmp=True)
        self.assertEqual(self.go()[0], [])

    def test_an_empty_hour_folder_does_not_block(self):
        self.hour("2026/12/01/10"); os.makedirs(os.path.join(self.root, "2026/12/01/12"))
        self.assertEqual(self.go()[0], ["2026-12-01"])

    def test_a_stray_file_in_the_day_folder_blocks_the_delete(self):
        self.hour("2026/12/01/10"); open(os.path.join(self.root, "2026/12/01/notes.txt"), "w").write("x")
        self.assertEqual(self.go()[0], []); self.assertTrue(self.exists("2026/12/01/10"))

    def test_dry_run_changes_nothing_even_when_replicated(self):
        self.hour("2026/12/01/10")
        self.assertEqual(self.go(apply=False)[0], ["2026-12-01"]); self.assertTrue(self.exists("2026/12/01/10"))


if __name__ == "__main__":
    unittest.main()
