"""Run inside the control image:  python -m unittest control.test_liveness"""
import unittest
from datetime import datetime, timedelta, timezone

from control import liveness

NOW = datetime(2026, 12, 8, 4, 0, 0, tzinfo=timezone.utc)


class Cur:
    def __init__(self, rows): self.rows = rows
    def fetchall(self): return self.rows
    def fetchone(self): return self.rows[0] if self.rows else None


class Conn:
    def __init__(self, endpoints):
        self.endpoints, self.seen, self.inserted, self.select_args, self.commits = endpoints, set(), [], None, 0

    def execute(self, sql, params=None):
        if sql.lstrip().startswith("SELECT"):
            self.select_args = params
            return Cur(self.endpoints)
        aid = params["alert_id"]
        if aid in self.seen:
            return Cur([])
        self.seen.add(aid); self.inserted.append(params)
        return Cur([(aid,)])

    def commit(self): self.commits += 1


def ep(tenant="t1", endpoint="e1", ago=600):
    return {"tenant_id": tenant, "endpoint_id": endpoint, "hostname": "h-" + endpoint, "last_seen": NOW - timedelta(seconds=ago)}


class Liveness(unittest.TestCase):
    def test_a_silent_endpoint_raises_one_tenant_attributed_alert(self):
        c = Conn([ep()])
        self.assertEqual(liveness.raise_silent_alerts(c, NOW, 180, 86400), 1)
        a = c.inserted[0]
        self.assertEqual((a["tenant_id"], a["source"], a["event_type"], a["severity"]), ("t1", "control_liveness", "agent_silent", "high"))
        self.assertIn('"customer_id": "t1"', a["raw_json"])
        self.assertEqual(c.commits, 1)

    def test_the_same_silence_is_not_alerted_twice(self):
        c = Conn([ep()])
        self.assertEqual(liveness.raise_silent_alerts(c, NOW, 180, 86400), 1)
        self.assertEqual(liveness.raise_silent_alerts(c, NOW + timedelta(seconds=15), 180, 86400), 0)

    def test_a_new_silence_after_a_fresh_checkin_is_a_new_alert(self):
        c = Conn([ep(ago=600)])
        liveness.raise_silent_alerts(c, NOW, 180, 86400)
        c.endpoints = [ep(ago=300)]
        self.assertEqual(liveness.raise_silent_alerts(c, NOW, 180, 86400), 1)

    def test_the_query_bounds_are_silence_threshold_and_window(self):
        c = Conn([])
        liveness.raise_silent_alerts(c, NOW, 180, 86400)
        self.assertEqual(c.select_args, (NOW - timedelta(seconds=180), NOW - timedelta(seconds=86400)))

    def test_zero_disables_it(self):
        c = Conn([ep()])
        self.assertEqual(liveness.raise_silent_alerts(c, NOW, 0, 86400), 0)
        self.assertIsNone(c.select_args)

    def test_two_tenants_get_separate_alerts(self):
        c = Conn([ep("t1", "e1"), ep("t2", "e1")])
        self.assertEqual(liveness.raise_silent_alerts(c, NOW, 180, 86400), 2)
        self.assertEqual({a["tenant_id"] for a in c.inserted}, {"t1", "t2"})


if __name__ == "__main__":
    unittest.main()
