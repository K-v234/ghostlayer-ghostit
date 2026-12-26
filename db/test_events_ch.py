"""Tests for the ClickHouse event path (schema, catalogue, shipper), using the embedded ClickHouse engine
(pip install chdb) and PostgreSQL.
  GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_events_ch -v     (from the db/ folder)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import psycopg

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

try:
    from chdb import session as chdb_session
except ImportError:
    raise unittest.SkipTest("chdb is not installed")

import pyarrow as pa
import pyarrow.parquet as pq

import event_catalogue as cat
import event_shipper as sh
import events_ch
import ghostit_db as G

HOUR = datetime(2026, 11, 22, 7, tzinfo=timezone.utc)
NOW_EPOCH = 1795332405                                   # 2026-11-22 07:06:45 UTC

SCHEMA = pa.schema([("id", pa.int64()), ("ts", pa.int64()), ("received_at", pa.int64()), ("pid", pa.int32()),
                    ("ppid", pa.int32()), ("uid", pa.int32()), ("gid", pa.int32()), ("comm", pa.string()),
                    ("type", pa.string()), ("score", pa.int16()), ("alert", pa.bool_()), ("reasons", pa.string()),
                    ("file", pa.string()), ("args", pa.string()), ("flags", pa.int32()), ("daddr", pa.string()),
                    ("dport", pa.int32()), ("family", pa.int32()), ("clone_flags", pa.int64()),
                    ("dpdp_pii_flag", pa.bool_()), ("integrity", pa.int32())])


class ChdbCh:
    """Test double with the same interface as events_ch.HttpCh, backed by the embedded engine."""

    def __init__(self, path):
        self.s = chdb_session.Session(path)
        self.fail_next = 0

    def command(self, sql):
        self.s.query(sql)

    def rows(self, sql):
        out = str(self.s.query(sql, "JSONCompact"))
        return [tuple(r) for r in json.loads(out)["data"]] if out.strip() else []

    def insert(self, table, columns, data, settings=None):
        if self.fail_next:
            self.fail_next -= 1
            raise RuntimeError("clickhouse unavailable")
        body = "\n".join(json.dumps(dict(zip(columns, row))) for row in zip(*data))
        st = ""
        if settings:
            st = " SETTINGS " + ", ".join("%s='%s'" % (k, v) for k, v in settings.items())
        self.s.query("INSERT INTO %s (%s)%s FORMAT JSONEachRow\n%s" % (table, ", ".join(columns), st, body))


def write_parquet(root, rel, rows):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cols = {f.name: [] for f in SCHEMA}
    for r in rows:
        for f in SCHEMA:
            cols[f.name].append(r.get(f.name))
    pq.write_table(pa.table(cols, schema=SCHEMA), path, row_group_size=3)
    return path


def ev(i, **kw):
    d = dict(id=1_800_000_000_000_000 + i, ts=1000 + i, received_at=NOW_EPOCH + i, pid=100 + i, ppid=1, uid=0, gid=0,
             comm="bash", type="read", score=10, alert=False, reasons="[]", file="/tmp/x", args="", flags=0,
             daddr=None, dport=0, family=0, clone_flags=0, dpdp_pii_flag=False, integrity=0)
    d.update(kw)
    return d


def fresh_pg():
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    G.migrate(DSN)


class Base(unittest.TestCase):
    def setUp(self):
        os.environ["GHOST_PG_DSN"] = DSN
        fresh_pg()
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "parquet")
        os.makedirs(self.root)
        self.ch = ChdbCh(os.path.join(self.tmp, "ch"))
        events_ch.migrate(self.ch)

    def tearDown(self):
        try:
            self.ch.s.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def pgn(self, sql):
        with G.connect(DSN) as c:
            return c.execute(sql).fetchone()["n"]


class Schema(Base):
    def test_migrate_idempotent_and_edit_refused(self):
        self.assertEqual(events_ch.migrate(self.ch), [])
        d = tempfile.mkdtemp()
        shutil.copy(os.path.join(HERE, "ch_migrations", "0001_events.sql"), d)
        open(os.path.join(d, "0001_events.sql"), "a").write("\n-- edited\n")
        with self.assertRaises(RuntimeError):
            events_ch.migrate(self.ch, d)

    def test_table_shape(self):
        ddl = str(self.ch.s.query("SHOW CREATE TABLE ghost_events", "TSVRaw"))
        for want in ("PARTITION BY toYYYYMMDD(received_dt)", "toIntervalDay(90)", "toIntervalDay(365)", "DateTime('UTC')",
                     "non_replicated_deduplication_window"):
            self.assertIn(want, ddl)

    def test_ttl_drops_old_raw_but_keeps_old_alert_for_a_year(self):
        old = int(datetime.now(timezone.utc).timestamp()) - 200 * 86400
        cols = [[1, 2], [1, 2], [old, old], [1, 1], [1, 1], [0, 0], [0, 0], ["a", "a"], ["read", "detection"],
                [1, 1], [False, False], ["[]", "[]"], ["", ""], ["", ""], [0, 0], ["", ""], [0, 0], [0, 0], [0, 0],
                [False, False], [0, 0], ["raw", "alert"], ["linux"] * 2, [""] * 2, [""] * 2, [""] * 2]
        self.ch.insert("ghost_events", events_ch.EVENT_COLUMNS, cols, {})
        self.ch.command("OPTIMIZE TABLE ghost_events FINAL")
        left = self.ch.rows("SELECT kind FROM ghost_events ORDER BY kind")
        self.assertEqual([k[0] for k in left], ["alert"])        # 200-day-old raw row gone, alert kept


class Catalogue(Base):
    def test_discover_register_and_meta(self):
        write_parquet(self.root, "2026/11/22/07/batch_1.parquet", [ev(i) for i in range(7)])
        write_parquet(self.root, "alerts/2026/11/22/07/batch_2.parquet", [ev(100, type="detection", alert=True)])
        os.makedirs(os.path.join(self.root, "2026/11/22/08"))
        open(os.path.join(self.root, "2026/11/22/08/batch_3.parquet.tmp"), "w").write("partial")   # in-flight write
        found = list(sh.discover(self.root))
        self.assertEqual(sorted((p, k) for p, k, _ in found),
                         [("2026/11/22/07/batch_1.parquet", "raw"), ("alerts/2026/11/22/07/batch_2.parquet", "alert")])
        self.assertEqual(sh.register_new(self.root), 2)
        self.assertEqual(sh.register_new(self.root), 0)                       # nothing new the second time
        with G.connect(DSN) as c:
            r = c.execute("SELECT * FROM event_files WHERE kind = 'raw'").fetchone()
        self.assertEqual((r["rows"], r["state"], r["min_id"], r["max_id"]),
                         (7, "pending", 1_800_000_000_000_000, 1_800_000_000_000_006))
        self.assertEqual((r["min_received"], r["max_received"]), (NOW_EPOCH, NOW_EPOCH + 6))
        self.assertEqual(r["partition_hour"], HOUR)
        self.assertEqual(sh.register_new(self.root, dry_run=True), 0)

    def test_since_skips_old_hours(self):
        write_parquet(self.root, "2026/11/22/07/batch_1.parquet", [ev(1)])
        write_parquet(self.root, "2026/11/20/03/batch_9.parquet", [ev(2)])
        self.assertEqual(sh.register_new(self.root, since=HOUR - timedelta(hours=2)), 1)

    def test_unreadable_file_is_skipped_not_fatal(self):
        write_parquet(self.root, "2026/11/22/07/batch_1.parquet", [ev(1)])
        os.makedirs(os.path.join(self.root, "2026/11/22/06"))
        open(os.path.join(self.root, "2026/11/22/06/batch_bad.parquet"), "w").write("not parquet")
        self.assertEqual(sh.register_new(self.root), 1)


class Shipping(Base):
    def setUp(self):
        super().setUp()
        write_parquet(self.root, "2026/11/22/07/batch_1.parquet", [ev(i) for i in range(7)])
        write_parquet(self.root, "alerts/2026/11/22/07/batch_2.parquet",
                      [ev(100, type="detection", alert=True, score=90, reasons='["x"]', daddr="10.0.0.1", dport=443)])
        sh.register_new(self.root)

    def test_backfill_ships_everything_and_verifies(self):
        out = sh.ship_pending(self.ch, self.root)
        self.assertEqual((out["shipped_files"], out["rows"], out["failed_files"]), (2, 8, 0))
        self.assertEqual(events_ch.count_events(self.ch), 8)
        self.assertEqual(events_ch.count_events(self.ch, "alert"), 1)
        v = sh.verify(self.ch)
        self.assertTrue(v["match"])
        self.assertEqual(self.pgn("SELECT count(*) AS n FROM event_files WHERE state = 'shipped'"), 2)
        row = self.ch.rows("SELECT type, score, reasons, daddr, dport, kind, host, toString(received_dt) "
                           "FROM ghost_events WHERE kind = 'alert'")[0]
        self.assertEqual(row[:7], ("detection", 90, '["x"]', "10.0.0.1", 443, "alert", "linux"))
        self.assertTrue(row[7].startswith("2026-11-22 07:"))
        self.assertEqual(sh.ship_pending(self.ch, self.root)["shipped_files"], 0)   # nothing left to do

    def test_reshipping_a_file_does_not_duplicate(self):
        sh.ship_pending(self.ch, self.root)
        with G.connect(DSN) as c:                          # simulate: crash after insert, before marking shipped
            for p in ("2026/11/22/07/batch_1.parquet", "alerts/2026/11/22/07/batch_2.parquet"):
                cat.requeue(c, p)
        out = sh.ship_pending(self.ch, self.root)
        self.assertEqual(out["shipped_files"], 2)
        self.assertEqual(events_ch.count_events(self.ch), 8)                          # still 8, not 16
        self.assertTrue(sh.verify(self.ch)["match"])

    def test_clickhouse_down_marks_failed_and_retries(self):
        self.ch.fail_next = 100
        out = sh.ship_pending(self.ch, self.root)
        self.assertEqual((out["shipped_files"], out["failed_files"]), (0, 2))
        self.assertEqual(self.pgn("SELECT count(*) AS n FROM event_files WHERE state = 'failed' AND attempts = 1"), 2)
        self.assertEqual(events_ch.count_events(self.ch), 0)
        self.ch.fail_next = 0
        with G.connect(DSN) as _c:
            _c.execute("UPDATE event_files SET last_attempt_at = now() - interval '2 hours'")    # the backoff has elapsed
        out = sh.ship_pending(self.ch, self.root)
        self.assertEqual((out["shipped_files"], out["failed_files"]), (2, 0))
        self.assertEqual(events_ch.count_events(self.ch), 8)

    def test_one_bad_file_does_not_block_the_rest(self):
        self.ch.fail_next = 1                              # the first insert fails, the rest go through
        out = sh.ship_pending(self.ch, self.root)
        self.assertEqual(out["failed_files"], 1)
        self.assertEqual(out["shipped_files"], 1)
        with G.connect(DSN) as _c:
            _c.execute("UPDATE event_files SET last_attempt_at = now() - interval '2 hours'")    # the backoff has elapsed
        self.assertEqual(sh.ship_pending(self.ch, self.root)["shipped_files"], 1)
        self.assertEqual(events_ch.count_events(self.ch), 8)

    def test_odd_values_are_clamped_not_fatal(self):
        write_parquet(self.root, "2026/11/22/09/batch_odd.parquet",
                      [ev(77, pid=-5, received_at=0, dport=70000, comm=None, file=None, score=None)])
        sh.register_new(self.root)
        sh.ship_pending(self.ch, self.root)
        r = self.ch.rows("SELECT pid, dport, comm, file, score, toString(received_dt) FROM ghost_events "
                         "WHERE id = %d" % (1_800_000_000_000_077))[0]
        self.assertEqual(r[:5], (0, 65535, "", "", 0))
        self.assertTrue(r[5].startswith("2026-11-22 09:"))                          # 0 became the file's hour

    def test_run_once_registers_recent_and_ships(self):
        write_parquet(self.root, "2026/11/22/08/batch_new.parquet", [ev(50)])
        self.ch.command("TRUNCATE TABLE ghost_events")
        with G.connect(DSN) as c:
            c.execute("DELETE FROM event_files")
        r = sh.run_once(self.ch, self.root, since_hours=None)
        self.assertEqual((r["registered"], r["shipped_files"], r["rows"]), (3, 3, 9))


if __name__ == "__main__":
    unittest.main()
