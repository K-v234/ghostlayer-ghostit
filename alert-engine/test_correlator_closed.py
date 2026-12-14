"""A closed incident is not reopened by a later alert (PostgreSQL test).
  cd alert-engine && GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_correlator_closed -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import unittest

import psycopg

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ghostit_db as G
from correlator import AlertCorrelator
from incidents import IncidentStore, RawAlert
from weights import AlertSource, Severity

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")
DEAD = "postgresql://nobody:x@127.0.0.1:1/none"


def hit(host="vm-test"):
    return RawAlert.create(source=AlertSource.DECEPTION, severity=Severity.CRITICAL, pid=0, host=host, comm="canary",
                           reason="Canary touched: fake .env file with credentials", event_type="detection",
                           raw_json='{"customer_id": "t1"}')


class T(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")

    def make(self, dsn=DSN):
        store = IncidentStore(dsn=dsn, tenant_id="t1")
        self.addCleanup(store.close)
        corr = AlertCorrelator(store)
        self.addCleanup(setattr, corr, "_running", False)
        return corr, store

    def closed_of(self, iid):
        with psycopg.connect(DSN, autocommit=True) as c:
            return c.execute("SELECT closed FROM incidents WHERE incident_id = %s", (iid,)).fetchone()[0]

    def test_an_open_incident_keeps_merging_alerts(self):
        corr, store = self.make()
        a, b = corr.ingest(hit()), corr.ingest(hit())
        self.assertEqual(a, b)
        self.assertEqual(store.get_incident(a).alert_count, 2)

    def test_a_closed_incident_is_not_reopened_and_the_next_alert_starts_a_new_one(self):
        corr, store = self.make()
        first = corr.ingest(hit())
        store.close_incident(first)
        second = corr.ingest(hit())
        self.assertNotEqual(first, second)
        self.assertTrue(self.closed_of(first))                     # still closed
        self.assertFalse(self.closed_of(second))
        self.assertEqual(corr.ingest(hit()), second)               # the new one keeps merging

    def test_another_host_is_unaffected(self):
        corr, store = self.make()
        a = corr.ingest(hit("h1")); b = corr.ingest(hit("h2"))
        store.close_incident(a)
        self.assertEqual(corr.ingest(hit("h2")), b)

    def test_a_store_that_is_down_never_stops_alerts_from_merging(self):
        corr, store = self.make(DEAD)
        a = corr.ingest(hit())
        self.assertEqual(corr.ingest(hit()), a)
        self.assertIsNone(store.is_closed(a))


if __name__ == "__main__":
    unittest.main()
