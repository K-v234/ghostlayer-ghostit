"""Event identity (Blueprint 05) reaches Parquet and the ClickHouse insert. Run: python3 lanes/test_event_identity.py"""
import os, sys, tempfile, unittest
from types import SimpleNamespace
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
for p in (HERE, os.path.join(ROOT, "db")):
    sys.path.insert(0, p)
NEW = ["event_uuid", "boot_id", "monotonic_sequence", "proc_start_ns", "parent_start_ns"]
EV = {"id": 1, "ts": 2, "received_at": 1795332405, "pid": 5, "ppid": 1, "comm": "x", "type": "open", "event_uuid": "u-1",
      "boot_id": "b1", "monotonic_sequence": 7, "proc_start_ns": 1795332000123456789, "parent_start_ns": 99}

class Migration(unittest.TestCase):
    def test_file(self):
        s = open(os.path.join(ROOT, "db", "ch_migrations", "0002_event_identity.sql")).read()
        for c in NEW:
            self.assertIn("ADD COLUMN IF NOT EXISTS " + c, s)

class Parquet(unittest.TestCase):
    def setUp(self):
        try:
            import pyarrow.parquet as pq, archive_writer as aw
        except Exception as e:
            self.skipTest("no pyarrow/archive_writer: %s" % e)
        self.pq, self.aw = pq, aw
    def write(self, events):
        p = os.path.join(tempfile.mkdtemp(), "a", "f.parquet"); self.aw.write_parquet(events, p); return self.pq.read_table(p)
    def test_roundtrip_and_defaults(self):
        t = self.write([EV, {"id": 2}]).to_pydict()
        self.assertEqual(t["event_uuid"], ["u-1", ""]); self.assertEqual(t["boot_id"], ["b1", ""])
        self.assertEqual(t["monotonic_sequence"], [7, 0]); self.assertEqual(t["proc_start_ns"], [1795332000123456789, 0])
        self.assertEqual(t["parent_start_ns"], [99, 0])
    def test_parquet_has_no_agent_column(self):
        # a column that only newer files carry breaks DuckDB's read over the mixed archive (schema mismatch in glob); the agent build
        # goes to ClickHouse through event_sink extras instead
        t = self.write([dict(EV, agent="linux-ebpf/0.3.1"), {"id": 2}])
        self.assertNotIn("agent", t.column_names)
    def test_shipper_columns_align_for_new_and_old_files(self):
        try:
            import event_shipper as sh, events_ch
        except Exception as e:
            self.skipTest("shipper not importable here: %s" % e)
        full = self.write([EV, {"id": 2}])
        for tbl in (full, full.drop(NEW)):
            cols = sh._columns(tbl, "raw", 1795332405, None)
            self.assertEqual(len(cols), len(events_ch.EVENT_COLUMNS_V3))
            self.assertTrue(all(len(c) == 2 for c in cols))
        old = sh._columns(full.drop(NEW), "raw", 1795332405, None)[-5:]
        self.assertEqual([c[0] for c in old], ["", "", 0, 0, 0])
        new = sh._columns(full, "raw", 1795332405, None)[-5:]
        self.assertEqual([c[0] for c in new], ["u-1", "b1", 7, 1795332000123456789, 99])

class Raw(unittest.TestCase):
    def test_build_carries_identity(self):
        try:
            import raw_archive_writer as rw
        except Exception as e:
            self.skipTest("raw writer not importable here: %s" % e)
        cls = next(v for v in vars(rw).values() if isinstance(v, type) and "_build" in vars(v))
        w = object.__new__(cls); w.to_event = lambda ev: {"pid": 1, "machine_id": "m"}; w._next_id = lambda now: 42
        ev = SimpleNamespace(event_id="u", boot_id="b", monotonic_sequence=5, tenant_id="t",
                             process=SimpleNamespace(start_time_ns=11, parent_start_time_ns=22))
        e = w._build(ev, 1795332405.0)
        self.assertEqual((e["event_uuid"], e["boot_id"], e["monotonic_sequence"], e["proc_start_ns"], e["parent_start_ns"]), ("u", "b", 5, 11, 22))
        e2 = w._build(SimpleNamespace(event_id="u2", tenant_id="t"), 1795332405.0)
        self.assertEqual((e2["boot_id"], e2["proc_start_ns"]), ("", 0))

if __name__ == "__main__":
    unittest.main(verbosity=2)
