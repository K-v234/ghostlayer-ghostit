"""Run inside the control image:  python -m unittest control.test_liveness_incidents"""
import unittest
from datetime import datetime, timedelta, timezone

from control import liveness

NOW = datetime(2026, 12, 8, 4, 0, 0, tzinfo=timezone.utc)
AID = "silent:t1:e1:100"


class Cur:
    def __init__(self, rows=None, rowcount=0): self.rows, self.rowcount = rows or [], rowcount
    def fetchall(self): return self.rows
    def fetchone(self): return self.rows[0] if self.rows else None


class Conn:
    def __init__(self, alerts, existing=(), closed=0):
        self.alerts, self.existing, self.closed_n = alerts, set(existing), closed
        self.incidents, self.links, self.args, self.commits = [], [], {}, 0

    def execute(self, sql, params=None):
        s = " ".join(sql.split())
        if s.startswith("SELECT alert_id"):
            self.args["alerts"] = params; return Cur(self.alerts)
        if s.startswith("SELECT 1 FROM incidents"):
            return Cur([{"x": 1}] if params[0] in self.existing else [])
        if s.startswith("INSERT INTO incidents"):
            self.incidents.append(params); return Cur([{"inserted": True}])
        if s.startswith("UPDATE alerts"):
            self.links.append(params); return Cur(rowcount=1)
        if s.startswith("UPDATE incidents"):
            self.args["close"] = params; return Cur(rowcount=self.closed_n)
        raise AssertionError("unexpected SQL: " + s[:60])

    def commit(self): self.commits += 1


def al(aid=AID, tenant="t1"):
    return {"alert_id": aid, "tenant_id": tenant, "host": "h1", "ts": NOW, "severity": "high",
            "reason": "Agent silent: no command-channel check-in for 600 s"}


class Incidents(unittest.TestCase):
    def test_a_silence_alert_gets_an_open_tenant_incident_linked_to_it(self):
        c = Conn([al()])
        self.assertEqual(liveness.sync_incidents(c, NOW, 180), (1, 0))
        i = c.incidents[0]
        self.assertEqual((i["incident_id"], i["tenant_id"], i["window_type"], i["severity"], i["closed"]),
                         (AID, "t1", "liveness", "high", False))
        self.assertIn(AID, i["alert_ids"])
        self.assertEqual(c.links, [(AID, AID)])
        self.assertEqual(c.commits, 1)

    def test_an_existing_incident_is_not_rewritten_or_reopened(self):
        c = Conn([al()], existing=[AID])
        self.assertEqual(liveness.sync_incidents(c, NOW, 180), (0, 0))
        self.assertEqual(c.incidents, [])
        self.assertEqual(c.links, [(AID, AID)])
        self.assertEqual(c.commits, 1)

    def test_nothing_to_do_changes_and_commits_nothing(self):
        c = Conn([])
        self.assertEqual(liveness.sync_incidents(c, NOW, 180), (0, 0))
        self.assertEqual((c.incidents, c.links, c.commits), ([], [], 0))

    def test_recovered_endpoints_close_their_incidents(self):
        c = Conn([], closed=2)
        self.assertEqual(liveness.sync_incidents(c, NOW, 180), (0, 2))
        self.assertEqual(c.commits, 1)

    def test_query_bounds(self):
        c = Conn([])
        liveness.sync_incidents(c, NOW, 180)
        self.assertEqual(c.args["alerts"], ("control_liveness", NOW - timedelta(days=7)))
        self.assertEqual(c.args["close"], ("control_liveness", NOW - timedelta(seconds=180)))

    def test_disabled_when_silence_threshold_is_zero(self):
        c = Conn([al()])
        self.assertEqual(liveness.sync_incidents(c, NOW, 0), (0, 0))
        self.assertEqual(c.incidents, [])
