"""IncidentStore (PostgreSQL) tests. Run inside the detection container or anywhere with the repo on the path:
  cd alert-engine && GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_incidents_pg -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone

import psycopg

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ghostit_db as G
from incidents import Incident, IncidentStore, RawAlert
from weights import AlertSource, Severity

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")
DEAD = "postgresql://nobody:x@127.0.0.1:1/none"          # connection refused
SRC, SEV = list(AlertSource)[0], list(Severity)[0]
T0 = datetime(2026, 1, 1, 6, 0, tzinfo=timezone.utc)


def mk(i="i1", n=1, closed=False, upd=0):
    return Incident(incident_id=i, created_at=T0, updated_at=T0 + timedelta(minutes=upd), host="h1",
                    severity=SEV, confidence=0.75, window_type="apt", tactic_id="TA0001",
                    tactic_name="Initial Access", technique_id="T1190", technique_name="Exploit",
                    alert_count=n, alert_ids=["a%d" % k for k in range(n)], sources=["ebpf"],
                    summary="sum", closed=closed)


def alert(i="x1"):
    return RawAlert(alert_id=i, source=SRC, severity=SEV, ts=T0, pid=7, host="h1", comm="bash",
                    reason="r", event_type="exec", raw_json='{"k": 1}')


class T(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        self.s = IncidentStore(dsn=DSN)
        self.addCleanup(self.s.close)
        self.raw = psycopg.connect(DSN, autocommit=True)

    def tearDown(self):
        self.raw.close()

    def n(self, table):
        return self.raw.execute("SELECT count(*) FROM " + table).fetchone()[0]

    def test_roundtrip_update_close(self):
        self.s.save_incident(mk(n=1))
        self.s.save_incident(mk(n=3, upd=1))                       # the correlator re-saves as the bucket grows
        got = self.s.get_incident("i1")
        self.assertEqual((got.alert_count, got.alert_ids, got.sources, got.severity, got.confidence, got.closed),
                         (3, ["a0", "a1", "a2"], ["ebpf"], SEV, 0.75, False))
        self.assertEqual(got.created_at, T0)
        self.assertEqual(self.s.incident_count(), 1)
        self.assertEqual([i.incident_id for i in self.s.get_open_incidents()], ["i1"])
        self.assertEqual([i.incident_id for i in self.s.get_open_incidents(host="h1", severity=SEV)], ["i1"])
        self.assertEqual(len(self.s.get_incidents_in_range(T0 - timedelta(hours=1), T0 + timedelta(hours=1))), 1)
        self.s.close_incident("i1")
        self.assertEqual(self.s.incident_count(closed=False), 0)
        self.assertIsNone(self.s.get_incident("nope"))

    def test_stale_close_and_alert_idempotent(self):
        self.s.save_incident(mk())
        self.assertEqual(self.s.close_stale(4), 1)                 # created months ago
        self.s.save_alert(alert(), "i1")
        self.s.save_alert(alert(), "i1")
        self.assertEqual(self.n("alerts"), 1)
        r = self.raw.execute("SELECT incident_id, source, pid, raw_json FROM alerts").fetchone()
        self.assertEqual(r, ("i1", SRC.value, 7, {"k": 1}))

    def test_outage_never_raises_then_replays_in_order(self):
        s = IncidentStore(dsn=DEAD)
        # PostgreSQL is down from the very start (detection can come up before the database does)
        t = time.monotonic()
        s.save_incident(mk("o1"))
        s.save_alert(alert("ox1"), "o1")
        self.assertLess(time.monotonic() - t, 6)
        self.assertEqual((len(s._spill), s.stats["outages"]), (2, 1))
        t = time.monotonic()
        s.save_incident(mk("o2"))                                  # inside the retry window: instant, no connect attempt
        self.assertLess(time.monotonic() - t, 0.2)
        self.assertEqual(len(s._spill), 3)
        s.close()
        s._dsn, s._down_until = DSN, 0.0                           # PostgreSQL is back
        s.save_incident(mk("o3"))
        self.assertEqual((len(s._spill), self.n("incidents"), self.n("alerts")), (0, 3, 1))
        self.assertEqual(s.stats["replayed"], 3)

    def test_rejected_row_is_dropped_not_queued_forever(self):
        bad = mk("bad")
        bad.confidence = "not-a-number"
        self.s.save_incident(bad)
        self.s.save_incident(mk("good"))
        self.assertEqual((self.s.stats["dropped"], len(self.s._spill), self.n("incidents")), (1, 0, 1))

    def test_spill_is_bounded(self):
        s = IncidentStore(dsn=DEAD)
        self.addCleanup(s.close)
        s.SPILL_MAX = 5
        for k in range(9):
            s.save_incident(mk("b%d" % k))
        self.assertEqual((len(s._spill), s.stats["dropped"]), (5, 4))
        self.assertEqual([r["incident_id"] for _, r in s._spill], ["b4", "b5", "b6", "b7", "b8"])   # oldest dropped


if __name__ == "__main__":
    unittest.main()
