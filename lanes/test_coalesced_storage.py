import os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
for p in (HERE, ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)
import archive_writer
try:
    from db import event_shipper
except Exception:
    import event_shipper
import pyarrow as pa
import pyarrow.parquet as pq

BASE = {"id": 1, "ts": 2, "received_at": 1_700_000_000, "pid": 3, "comm": "x", "type": "accept4"}


def idx():
    return event_shipper.events_ch.EVENT_COLUMNS_V3.index("coalesced")


class CoalescedStorage(unittest.TestCase):
    def _shipped(self, events):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.parquet")
            archive_writer.write_parquet(events, path)
            t = pq.read_table(path)
            return t, event_shipper._columns(t, "raw", 1_700_000_000)

    def test_missing_value_is_one_and_counts_are_kept(self):
        t, cols = self._shipped([dict(BASE), dict(BASE, coalesced=5)])
        self.assertEqual(t["coalesced"].to_pylist(), [1, 5])
        self.assertEqual(cols[idx()], [1, 5])
        self.assertEqual(len(cols), len(event_shipper.events_ch.EVENT_COLUMNS_V3))

    def test_junk_negative_and_huge_values_are_clamped(self):
        t, _ = self._shipped([dict(BASE, coalesced="junk"), dict(BASE, coalesced=-4), dict(BASE, coalesced=10 ** 12)])
        self.assertEqual(t["coalesced"].to_pylist(), [1, 1, 1_000_000])

    def test_old_files_without_the_column_default_to_one(self):
        old = pa.table({"id": [1, 2], "ts": [1, 2], "received_at": [1_700_000_000] * 2})
        self.assertEqual(event_shipper._columns(old, "raw", 1_700_000_000)[idx()], [1, 1])


if __name__ == "__main__":
    unittest.main()
