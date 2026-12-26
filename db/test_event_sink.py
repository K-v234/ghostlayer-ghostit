"""Tests for what the pipeline uses: event_sink (ship on flush, backoff, retention, ids, bytes) and event_queries.
  GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_event_sink -v     (from the db/ folder)
Needs chdb (embedded ClickHouse) like test_events_ch. WARNING: wipes schema 'public' of the *_test database."""
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from test_events_ch import DSN, NOW_EPOCH, Base, ev, write_parquet     # noqa: E402  (skips if chdb is missing)

import event_catalogue as cat      # noqa: E402
import event_queries as Q          # noqa: E402
import event_shipper as sh         # noqa: E402
import event_sink as sink          # noqa: E402
import events_ch                   # noqa: E402
import ghostit_db as G             # noqa: E402

REL = "2026/11/22/07/batch_a.parquet"
AREL = "alerts/2026/11/22/07/batch_b.parquet"


class SinkBase(Base):
    def setUp(self):
        super().setUp()
        sink.set_client(self.ch)

    def tearDown(self):
        sink.set_client(None)
        super().tearDown()

    def ch_rows(self, sql):
        return self.ch.rows(sql)


class Shipping(SinkBase):
    def test_flush_path_ships_with_host_agent_customer(self):
        events = [ev(i) for i in range(4)]
        path = write_parquet(self.root, REL, events)
        extra = [dict(host="windows", agent="windows-c9", customer_id="acme", machine_id="m1")] * 2 + \
                [dict(host="linux", agent="linux-c1", customer_id="", machine_id="m2")] * 2
        self.assertTrue(sink.ship_written(self.root, path, [dict(e, **x) for e, x in zip(events, extra)]))
        self.assertEqual(events_ch.count_events(self.ch), 4)
        r = self.ch_rows("SELECT host, agent, customer_id, machine_id FROM ghost_events ORDER BY id")
        self.assertEqual([tuple(x) for x in r], [("windows", "windows-c9", "acme", "m1")] * 2 +
                         [("linux", "linux-c1", "", "m2")] * 2)
        with G.connect(DSN) as c:
            row = c.execute("SELECT state, rows FROM event_files WHERE path = %s", (REL,)).fetchone()
        self.assertEqual((row["state"], row["rows"]), ("shipped", 4))

    def test_alert_file_is_kind_alert(self):
        events = [ev(9, type="detection", alert=True)]
        path = write_parquet(self.root, AREL, events)
        self.assertTrue(sink.ship_written(self.root, path, events))
        self.assertEqual(events_ch.count_events(self.ch, "alert"), 1)

    def test_clickhouse_down_backs_off_and_the_loop_catches_up(self):
        events = [ev(i) for i in range(3)]
        path = write_parquet(self.root, REL, events)
        self.ch.fail_next = 1
        self.assertFalse(sink.ship_written(self.root, path, events))            # fails, never raises
        self.assertFalse(sink.available())                                       # backing off
        self.assertFalse(sink.ship_written(self.root, path, events))             # skipped without trying
        self.assertEqual(events_ch.count_events(self.ch), 0)
        with G.connect(DSN) as c:
            self.assertEqual(c.execute("SELECT state FROM event_files").fetchone()["state"], "failed")
        sink.reset_backoff()
        with G.connect(DSN) as _c:
            _c.execute("UPDATE event_files SET last_attempt_at = now() - interval '2 hours'")    # the backoff has elapsed
        r = sh.run_once(self.ch, self.root)                                      # what the background loop does
        self.assertEqual((r["shipped_files"], r["failed_files"]), (1, 0))
        self.assertEqual(events_ch.count_events(self.ch), 3)

    def test_a_file_shipped_later_by_the_loop_keeps_its_tenant(self):
        """The archive writer stores customer_id / machine_id / host / agent in the Parquet file. When the immediate ship fails, the loop
        ships the file without the caller's values: the rows must still carry the file's tenant (they used to get '' and became invisible)."""
        import pyarrow as pa
        import pyarrow.parquet as pq
        events = [ev(i) for i in range(4)]
        path = write_parquet(self.root, REL, events)
        t = pq.read_table(path)
        for name, vals in (("customer_id", ["acme", "acme", "beta", ""]), ("machine_id", ["m1", "m1", "m2", ""]),
                           ("host", ["linux", "windows", "linux", ""]), ("agent", ["a1", "a1", "a2", ""])):
            t = t.append_column(name, pa.array(vals, pa.string()))
        pq.write_table(t, path, row_group_size=3)
        self.ch.fail_next = 1
        self.assertFalse(sink.ship_written(self.root, path, events))             # the immediate ship fails
        sink.reset_backoff()
        with G.connect(DSN) as _c:
            _c.execute("UPDATE event_files SET last_attempt_at = now() - interval '2 hours'")    # the backoff has elapsed
        r = sh.run_once(self.ch, self.root)                                      # the loop ships it without extras
        self.assertEqual((r["shipped_files"], r["failed_files"]), (1, 0))
        rows = self.ch_rows("SELECT customer_id, machine_id, host, agent FROM ghost_events ORDER BY id")
        self.assertEqual([tuple(x) for x in rows], [("acme", "m1", "linux", "a1"), ("acme", "m1", "windows", "a1"),
                                                    ("beta", "m2", "linux", "a2"), ("", "", "linux", "")])

    def test_postgres_down_never_raises(self):
        events = [ev(1)]
        path = write_parquet(self.root, REL, events)
        old = os.environ.get("GHOST_PG_DSN")
        os.environ["GHOST_PG_DSN"] = "postgresql://nobody:x@127.0.0.1:1/none?connect_timeout=2"
        try:
            sink.set_client(self.ch)
            self.assertFalse(sink.ship_written(self.root, path, events))
        finally:
            os.environ["GHOST_PG_DSN"] = old
        sink.reset_backoff()
        # REL is a fixed 2026-11-22 partition: pass since_hours=None so the scan is not limited to the last 3 hours
        self.assertEqual(sh.run_once(self.ch, self.root, since_hours=None)["shipped_files"], 1)    # picked up afterwards

    def test_direct_then_loop_does_not_duplicate(self):
        events = [ev(i) for i in range(5)]
        path = write_parquet(self.root, REL, events)
        sink.ship_written(self.root, path, events)
        with G.connect(DSN) as c:
            cat.requeue(c, REL)                                                  # e.g. crash before marking shipped
        sh.run_once(self.ch, self.root)
        self.assertEqual(events_ch.count_events(self.ch), 5)

    def test_extras_must_line_up(self):
        path = write_parquet(self.root, REL, [ev(1), ev(2)])
        sh.register_new(self.root)
        with self.assertRaises(RuntimeError):
            sh.ship_file(self.ch, self.root, REL, "raw", sh.parse_rel(REL)[1], 2, {"host": ["only-one"]})
        self.assertEqual(events_ch.count_events(self.ch), 0)


class Ids(SinkBase):
    def test_max_event_id_uses_clickhouse_and_catalogue(self):
        self.assertIsNone(sink.max_event_id())
        events = [ev(i) for i in range(3)]
        path = write_parquet(self.root, REL, events)
        sink.ship_written(self.root, path, events)
        self.assertEqual(sink.max_event_id(), 1_800_000_000_000_002)
        write_parquet(self.root, "2026/11/22/08/batch_c.parquet", [ev(500)])      # registered, not shipped yet
        sh.register_new(self.root)
        self.assertEqual(sink.max_event_id(), 1_800_000_000_000_500)


class Retention(SinkBase):
    def test_deletes_old_shipped_files_only(self):
        old_p = write_parquet(self.root, "2026/07/01/03/batch_old.parquet", [ev(1)])
        new_p = write_parquet(self.root, REL, [ev(2)])
        al_p = write_parquet(self.root, "alerts/2026/07/01/03/batch_oldalert.parquet", [ev(3, type="detection")])
        unshipped = write_parquet(self.root, "2026/06/01/03/batch_unshipped.parquet", [ev(4)])
        sh.register_new(self.root)
        with G.connect(DSN) as c:
            for p in ("2026/07/01/03/batch_old.parquet", REL, "alerts/2026/07/01/03/batch_oldalert.parquet"):
                cat.mark_shipped(c, p)
        now = datetime(2026, 11, 22, 8, tzinfo=timezone.utc)
        n = sink.retention(self.root, now=now)
        self.assertEqual(n, 1)                                                    # raw >90d shipped; alert <365d kept
        self.assertFalse(os.path.exists(old_p))
        self.assertTrue(os.path.exists(new_p) and os.path.exists(al_p) and os.path.exists(unshipped))
        self.assertFalse(os.path.isdir(os.path.dirname(old_p)))                   # empty hour dir removed
        self.assertEqual(self.pgn("SELECT count(*) AS n FROM event_files WHERE state = 'deleted'"), 1)
        self.assertEqual(sink.retention(self.root, now=now), 0)                   # nothing more to do
        n = sink.retention(self.root, now=now + timedelta(days=400))
        self.assertEqual(n, 2)                                                    # now the alert and the recent raw go too

    def test_missing_file_is_still_marked_deleted(self):
        p = write_parquet(self.root, "2026/07/01/03/batch_old.parquet", [ev(1)])
        sh.register_new(self.root)
        with G.connect(DSN) as c:
            cat.mark_shipped(c, "2026/07/01/03/batch_old.parquet")
        os.remove(p)
        self.assertEqual(sink.retention(self.root, now=datetime(2026, 11, 22, tzinfo=timezone.utc)), 1)


class Bytes(SinkBase):
    def test_catalogue_bytes(self):
        write_parquet(self.root, REL, [ev(1)])
        sh.register_new(self.root)
        b = sink.catalogue_bytes(max_age=0)
        self.assertEqual(b, os.path.getsize(os.path.join(self.root, REL)))


class History(SinkBase):
    def setUp(self):
        super().setUp()
        rows = [ev(1, comm="Bash", type="read", file="/etc/passwd", score=10),
                ev(2, comm="python3", type="sendto", file="socket:[1]", score=80),
                ev(3, comm="redis-server", type="read", file="/var/lib/redis/x", score=40),
                ev(4, comm="it's", type="read", file="a\\b", score=10),
                ev(5, comm="old", type="read", file="x", score=10, received_at=NOW_EPOCH - 20 * 86400)]
        path = write_parquet(self.root, REL, rows)
        extras = [dict(customer_id="acme")] + [dict(customer_id="")] * 4
        sink.ship_written(self.root, path, [dict(e, **x) for e, x in zip(rows, extras)])
        self.now = NOW_EPOCH + 100

    def ids(self, **kw):
        kw.setdefault("now", self.now)
        return [int(r["id"]) - 1_800_000_000_000_000 for r in Q.history(self.ch, **kw)]

    def test_filters_order_and_limit(self):
        self.assertEqual(self.ids(), [4, 3, 2, 1])                                # newest ts first; 20-day-old row outside 7d
        self.assertEqual(self.ids(days_back=30), [5, 4, 3, 2, 1][0:0] + sorted([5, 4, 3, 2, 1], key=lambda i: -(1000 + i)))
        self.assertEqual(self.ids(min_score=40), [3, 2])
        self.assertEqual(self.ids(event_type="sendto"), [2])
        self.assertEqual(self.ids(comm_pattern="BASH"), [1])                      # ILIKE: case-insensitive substring
        self.assertEqual(self.ids(file_pattern="passwd"), [1])
        self.assertEqual(self.ids(customer_id="acme"), [1])
        self.assertEqual(self.ids(limit=2), [4, 3])
        self.assertEqual(self.ids(comm_pattern="python", min_score=50, event_type="sendto"), [2])

    def test_hostile_input_is_data_not_sql(self):
        self.assertEqual(self.ids(comm_pattern="it's"), [4])                      # quote
        self.assertEqual(self.ids(file_pattern="a\\b"), [4])                      # backslash
        self.assertEqual(self.ids(comm_pattern="x' OR 1=1 --"), [])
        self.assertEqual(self.ids(event_type="read'; DROP TABLE ghost_events; --"), [])
        self.assertEqual(events_ch.count_events(self.ch), 5)                      # table intact

    def test_row_shape(self):
        r = Q.history(self.ch, now=self.now, limit=1)[0]
        self.assertEqual(list(r), Q.HISTORY_COLUMNS)
        self.assertEqual(r["host"], "linux")
        self.assertIn(r["alert"], (False, 0))


if __name__ == "__main__":
    unittest.main()
