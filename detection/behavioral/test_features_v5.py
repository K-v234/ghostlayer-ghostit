"""Schema v5 (offline): Windows file rename/delete features. Fixtures follow what the Windows agent sends (the NEW name only on a rename)."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features_v2 as V  # noqa: E402
import feature_record as FR  # noqa: E402

T0 = 1790000000.0


def ev(t, path, pid=7, **kw):
    d = {"type": t, "pid": pid, "comm": "powershell", "file": path, "ts": T0 + 1}
    d.update(kw)
    return d


def window(cls, platform, events):
    w = cls("host", platform, window_start=T0, window_sec=15.0)
    for e in events:
        w.add_event(e)
    return w.compute()


BULK = [ev("file_rename", "C:\\Users\\a\\Documents\\f%d.locked" % i) for i in range(30)] + \
       [ev("file_delete", "C:\\Users\\a\\Documents\\f%d.txt" % i) for i in range(45)] + \
       [ev("file_write", "C:\\Users\\a\\Documents\\f%d.txt" % i) for i in range(5)]


class V5(unittest.TestCase):
    def test_windows_counts(self):
        v, o, _ = window(V.WindowV5, "windows", BULK)
        self.assertTrue(o["file_rename_rate"] and o["file_delete_rate"] and o["rename_ext_unique_ct"])
        self.assertAlmostEqual(v["file_rename_rate"], 30 / 0.25)       # 30 renames in 15 s
        self.assertAlmostEqual(v["file_delete_rate"], 45 / 0.25)
        self.assertAlmostEqual(v["rename_ext_unique_ct"], 1 / (15 / 3600))   # one new extension (.locked)

    def test_old_schemas_ignore_them_as_before(self):
        v4, o4, _ = window(V.WindowV4, "windows", BULK)
        self.assertNotIn("file_rename_rate", v4)
        w = V.WindowV4("host", "windows", window_start=T0, window_sec=15.0)
        for e in BULK:
            w.add_event(e)
        self.assertEqual(w.unmapped, 75)                                 # v4 behaviour unchanged

    def test_v4_part_identical(self):
        for plat in ("windows", "linux"):
            v4, o4, q4 = window(V.WindowV4, plat, BULK)
            v5, o5, q5 = window(V.WindowV5, plat, BULK)
            self.assertEqual({n: v5[n] for n in V.NAMES_V4}, v4)
            self.assertEqual({n: o5[n] for n in V.NAMES_V4}, o4)
            self.assertEqual(q4, q5)

    def test_linux_unobserved_never_zero(self):
        v, o, _ = window(V.WindowV5, "linux", BULK)
        for n in ("file_rename_rate", "file_delete_rate", "rename_ext_unique_ct"):
            self.assertFalse(o[n])
            self.assertEqual(v[n], 0.0)

    def test_unknown_platform_unobserved(self):
        _, o, _ = window(V.WindowV5, "unknown", BULK)
        self.assertFalse(o["file_rename_rate"])

    def test_lost_events_unobserved(self):
        _, o, _ = window(V.WindowV5, "windows", BULK + [{"type": "telemetry_loss", "ts": T0 + 2}])
        self.assertFalse(o["file_rename_rate"] or o["file_delete_rate"])

    def test_quiet_windows_windows_observed_zero(self):
        v, o, _ = window(V.WindowV5, "windows", [ev("file_write", "C:\\a.txt")])
        self.assertTrue(o["file_rename_rate"])
        self.assertEqual(v["file_rename_rate"], 0.0)

    def test_coalesced_counted(self):
        v, _, _ = window(V.WindowV5, "windows", [ev("file_delete", "C:\\a.txt", coalesced=100)])
        self.assertAlmostEqual(v["file_delete_rate"], 100 / 0.25)

    def test_rename_without_extension(self):
        v, o, _ = window(V.WindowV5, "windows", [ev("file_rename", "C:\\Users\\a\\Documents\\notes")])
        self.assertEqual(v["rename_ext_unique_ct"], 0.0)
        self.assertGreater(v["file_rename_rate"], 0)

    def test_record_roundtrip(self):
        v, o, q = window(V.WindowV5, "windows", BULK)
        r = FR.writer_record_v5(v, o, T0, quality=q)
        self.assertEqual(r["feature_schema_id"], "ghost.behaviour.v5")
        self.assertEqual(len(r["v"]), len(V.NAMES_V5))
        self.assertEqual(r["names_sha256"], FR.SCHEMAS["ghost.behaviour.v5"][1])


if __name__ == "__main__":
    unittest.main()
