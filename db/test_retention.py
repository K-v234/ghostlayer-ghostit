"""WI-PR-02 retention: nothing goes without a configured period; dry run counts; apply deletes only old rows. GHOST_PG_DSN to a *_test db."""
import os
import unittest
from datetime import datetime, timezone

import ghostit_db as G
import stores as S
import retention as R
import test_db as T


class Retention(unittest.TestCase):
    def setUp(self):
        T.fresh()
        self.c = G.connect(T.DSN)
        self.c.autocommit = True
        S.upsert_endpoint(self.c, "t", "ep", hostname="h")
        S.upsert_incident(self.c, T.inc("i1", host="h", tenant_id="t"))
        for i in ("new", "old"):
            S.upsert_alert(self.c, dict(alert_id=i, incident_id="i1", tenant_id="t", source="ebpf", severity="high", ts=datetime.now(timezone.utc), host="h"))      # relative to now: a fixed date ages past the 365-day window
        n = self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"]
        self.assertGreater(n, 0, "the fixture incident must carry at least one alert")
        self.old = self.c.execute("UPDATE alerts SET ts = now() - interval '400 days' WHERE alert_id = 'old'").rowcount

    def tearDown(self):
        self.c.close()

    def test_nothing_is_deleted_without_a_configured_period(self):
        before = self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"]
        res = R.run(self.c, apply=True, env={})
        self.assertIn("skipped", res["alerts"])
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"], before)

    def test_dry_run_counts_and_apply_deletes_only_old_rows(self):
        env = {"GHOST_RETENTION_DAYS_ALERTS": "365"}
        before = self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"]
        self.assertEqual(R.run(self.c, apply=False, env=env)["alerts"]["would_delete"], 1)
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"], before)
        self.assertEqual(R.run(self.c, apply=True, env=env, batch=1)["alerts"]["deleted"], 1)
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"], before - 1)
        self.assertEqual(R.run(self.c, apply=True, env=env)["alerts"]["deleted"], 0)       # a re-run finds nothing

    def test_open_gcrf_recoveries_are_never_deleted(self):
        for st, fin in (("committed", "now() - interval '400 days'"), ("running", "now() - interval '400 days'"), ("committed", "now()")):
            self.c.execute("INSERT INTO gcrf_recoveries (tenant_id, resource, state, finished_at) VALUES ('t','r',%s," + fin + ")", (st,))
        r = R.run(self.c, apply=True, env={"GHOST_RETENTION_DAYS_GCRF_RECOVERIES": "365"})
        self.assertEqual(r["gcrf_recoveries"]["deleted"], 1)
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM gcrf_recoveries").fetchone()["n"], 2)

    def test_a_bad_period_is_refused(self):
        with self.assertRaises(ValueError):
            R.run(self.c, env={"GHOST_RETENTION_DAYS_ALERTS": "0"})


if __name__ == "__main__":
    unittest.main()
