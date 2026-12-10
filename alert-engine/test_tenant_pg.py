"""Tenant truth tests (PostgreSQL). GHOST_PG_DSN must name a database ending in _test; these tests wipe schema 'public'."""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ghostit_db as G
import stores
import dashboard_queries as Q
from incidents import Incident, IncidentStore, RawAlert
from weights import AlertSource, Severity

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")
SRC, SEV = list(AlertSource)[0], list(Severity)[0]
T0 = datetime(2026, 1, 1, 6, 0, tzinfo=timezone.utc)


def inc(i):
    return Incident(incident_id=i, created_at=T0, updated_at=T0 + timedelta(minutes=1), host="h1", severity=SEV, confidence=0.5, window_type="apt",
                    tactic_id="TA1", tactic_name="x", technique_id="T1", technique_name="y", alert_count=1, alert_ids=["a"], sources=["ebpf"], summary="s", closed=False)


def alert(i, customer=None):
    raw = json.dumps({"customer_id": customer} if customer else {"k": 1})
    return RawAlert(alert_id=i, source=SRC, severity=SEV, ts=T0, pid=1, host="h1", comm="bash", reason="r", event_type="exec", raw_json=raw)


class T(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
        self.s = IncidentStore(DSN, tenant_id="default")

    def tearDown(self):
        self.s.close()

    def q(self, sql, *a):
        with psycopg.connect(DSN, row_factory=dict_row) as c:
            return c.execute(sql, a).fetchall()

    def tenants(self):
        return ({r["incident_id"]: r["tenant_id"] for r in self.q("SELECT incident_id, tenant_id FROM incidents")},
                {r["alert_id"]: r["tenant_id"] for r in self.q("SELECT alert_id, tenant_id FROM alerts")})

    def test_alert_tenant_comes_from_the_alert_and_falls_back_to_the_process_tenant(self):
        self.s.save_alert(alert("a1", "acme"), "i1"); self.s.save_alert(alert("a2"), "i1")
        self.assertEqual(self.tenants()[1], {"a1": "acme", "a2": "default"})

    def test_incident_adopts_its_alerts_tenant_in_either_write_order(self):
        self.s.save_incident(inc("i1")); self.s.save_alert(alert("a1", "acme"), "i1")        # incident first
        self.s.save_alert(alert("a2", "beta"), "i2"); self.s.save_incident(inc("i2"))        # alert first
        self.assertEqual(self.tenants()[0], {"i1": "acme", "i2": "beta"})

    def test_a_real_tenant_is_never_moved_and_updates_keep_it(self):
        self.s.save_alert(alert("a1", "acme"), "i1"); self.s.save_incident(inc("i1"))
        self.s.save_alert(alert("a2", "beta"), "i1"); self.s.save_incident(inc("i1"))
        self.assertEqual(self.tenants()[0], {"i1": "acme"})

    def test_reads_are_scoped_and_operators_see_everything(self):
        for i, t in (("i1", "acme"), ("i2", "beta"), ("i3", "acme")):
            self.s.save_alert(alert("a" + i, t), i); self.s.save_incident(inc(i))
        with psycopg.connect(DSN, row_factory=dict_row) as c:
            ids = lambda t: sorted(x["incident_id"] for x in Q.incidents_payload(c, 50, tenant=t)["incidents"])
            self.assertEqual(ids("acme"), ["i1", "i3"]); self.assertEqual(ids("beta"), ["i2"]); self.assertEqual(ids("nobody"), [])
            self.assertEqual(ids(None), ["i1", "i2", "i3"]); self.assertEqual(len(Q.incidents_payload(c, 50)["incidents"]), 3)
            self.assertEqual(Q.open_counts(c, tenant="acme"), (2, 2)); self.assertEqual(Q.open_counts(c), (3, 3))   # SEV is the first Severity member (critical)

    def test_backfill_migration_assigns_existing_rows_and_leaves_unknown_ones(self):
        self.s.save_incident(inc("i1")); self.s.save_incident(inc("i2"))
        with psycopg.connect(DSN, autocommit=True) as c:      # old-style rows: everything on the placeholder
            for aid, inc_id, cust in (("a1", "i1", "acme"), ("a2", "i2", None)):
                c.execute("INSERT INTO alerts (alert_id, incident_id, tenant_id, source, severity, ts, raw_json) VALUES (%s,%s,'default','s','high',%s,%s::jsonb)",
                          (aid, inc_id, T0, json.dumps({"customer_id": cust} if cust else {})))
            sql = open(os.path.join(os.path.dirname(os.path.abspath(G.__file__)), "migrations", "0008_tenant_backfill.sql")).read()
            c.execute(sql); c.execute(sql)                      # idempotent
        self.assertEqual(self.tenants(), ({"i1": "acme", "i2": "default"}, {"a1": "acme", "a2": "default"}))


if __name__ == "__main__":
    unittest.main()
