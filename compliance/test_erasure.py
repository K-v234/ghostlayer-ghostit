"""Erasure against a real PostgreSQL (GHOST_PG_DSN, a database whose name ends in _test: it is wiped) and an embedded ClickHouse engine.
   cd <repo>; GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest compliance.test_erasure -v   (db/ and . on sys.path)"""
import os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
for p in (os.path.join(ROOT, "db"), ROOT):
    if p not in sys.path: sys.path.insert(0, p)
import psycopg
DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")
from datetime import datetime, timezone
import duckdb
from chdb import session
import ghostit_db as G, stores as S, compliance_store as CS
from compliance import erasure_api as E

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
_SEQ = [0]


class Ch:
    """Embedded ClickHouse with the real ghost_events columns that matter here (one database per instance)."""
    def __init__(self, fail_delete=False, keep_rows=False):
        _SEQ[0] += 1; self.db = "e%d" % _SEQ[0]; self.fail_delete, self.keep_rows = fail_delete, keep_rows
        self.s = session.Session(); self.s.query("CREATE DATABASE " + self.db)
        self.s.query("CREATE TABLE %s.ghost_events (id UInt64, customer_id String, machine_id String, comm String, kind String) ENGINE = MergeTree ORDER BY (customer_id, id)" % self.db)
        self.n = 0
    def add(self, cust, k=1, kind="raw"):
        for _ in range(k):
            self.n += 1
            self.s.query("INSERT INTO %s.ghost_events VALUES (%d, '%s', 'm1', 'x', '%s')" % (self.db, self.n, cust, kind))
    def count(self, cust): return int(self.scalar("SELECT count() FROM ghost_events WHERE customer_id = '%s'" % cust))
    def scalar(self, sql): return str(self.s.query(sql.replace("ghost_events", self.db + ".ghost_events") + " FORMAT TabSeparated")).strip().split("\n")[0]
    def command(self, sql):
        if self.fail_delete: raise RuntimeError("ClickHouse refused: not enough privileges")
        if self.keep_rows: return                                                    # a delete that silently did nothing
        self.s.query(sql.replace("ghost_events", self.db + ".ghost_events").replace(" SETTINGS mutations_sync = 1", "") if False else sql.replace("ghost_events", self.db + ".ghost_events"))


def fresh():
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
    G.migrate(DSN)


def seed(c):
    for k, t in (("i1", "cust"), ("i2", "cust"), ("i3", "other")):
        S.upsert_incident(c, dict(incident_id=k, tenant_id=t, host="web-1", created_at=T0, updated_at=T0, severity="high", confidence=.9, window_type="apt",
                                  tactic_id="T", tactic_name="t", technique_id="T1", technique_name="t"))
    for k, t, h in (("a1", "cust", "web-1"), ("a2", "cust", "web-1"), ("a3", "other", "web-1"), ("a4", "other", "cust")):   # a4: another tenant's alert on a host NAMED cust
        S.upsert_alert(c, dict(alert_id=k, incident_id="i1", tenant_id=t, source="ebpf", severity="high", ts=T0, host=h))
    for cid, t in (("c1", "cust"), ("c2", "other")):
        c.execute("INSERT INTO consent_records (consent_id, customer_id, entity, purpose, granted, granted_at) VALUES (%s,%s,'app','analytics',true,%s)", (cid, t, T0))
    c.execute("INSERT INTO breach_records (breach_id, incident_id, customer_id, dpo_email, detected_at, notification_due, severity, summary) VALUES ('b1','i1','cust','d@x',%s,%s,'high','s')", (T0, T0))
    c.commit()


class T(unittest.TestCase):
    def setUp(self):
        fresh(); self.c = G.connect(DSN); seed(self.c)
        self.empty = os.path.join(tempfile.mkdtemp(), "events.db")
    def tearDown(self): self.c.close()
    def n(self, table, where="true"): return self.c.execute("SELECT count(*) AS n FROM %s WHERE %s" % (table, where)).fetchone()["n"]
    def api(self, ch=None): return E.ErasureAPI(dsn=DSN, events_db=self.empty, ch=ch)
    def detail(self, rid): return self.c.execute("SELECT detail FROM erasure_records WHERE erasure_id = %s", (rid,)).fetchone()["detail"]

    def test_postgres_erases_by_tenant_not_by_host_name(self):
        r = self.api(Ch()).request_erasure("cust")
        self.assertEqual((self.n("incidents"), self.n("alerts"), self.n("consent_records")), (1, 2, 1))
        self.assertEqual(self.n("alerts", "alert_id = 'a4'"), 1, "an alert of another tenant on a host named like the customer must survive")
        self.assertEqual(self.n("breach_records"), 1)                                  # legal record kept
        self.assertEqual(self.n("erasure_records"), 1)

    def test_clickhouse_rows_are_deleted_counted_and_only_for_that_customer(self):
        ch = Ch(); ch.add("cust", 7); ch.add("cust", 3, "alert"); ch.add("other", 5); ch.add("", 4)
        r = self.api(ch).request_erasure("cust")
        self.assertEqual((ch.count("cust"), ch.count("other"), ch.count("")), (0, 5, 4))
        d = self.detail(r.erasure_id)
        self.assertEqual(d["clickhouse"], {"status": "done", "rows": 10})
        self.assertEqual((r.status, r.rows_deleted), ("complete", 2 + 2 + 1 + 10))      # PostgreSQL: 2 incidents + 2 alerts + 1 consent = 5, plus 10 telemetry rows
    
    def test_failed_clickhouse_makes_the_record_failed_but_still_erases_postgres(self):
        ch = Ch(fail_delete=True); ch.add("cust", 2)
        r = self.api(ch).request_erasure("cust")
        self.assertEqual(r.status, "failed"); self.assertEqual(ch.count("cust"), 2)
        d = self.detail(r.erasure_id)
        self.assertEqual(d["clickhouse"]["status"], "failed"); self.assertIn("privileges", d["clickhouse"]["reason"])
        self.assertEqual(d["postgres"]["status"], "done"); self.assertEqual(self.n("alerts", "tenant_id = 'cust'"), 0)

    def test_a_delete_that_left_rows_behind_is_a_failure(self):
        ch = Ch(keep_rows=True); ch.add("cust", 4)
        r = self.api(ch).request_erasure("cust")
        self.assertEqual(r.status, "failed"); self.assertIn("still present", self.detail(r.erasure_id)["clickhouse"]["reason"])

    def test_unconfigured_clickhouse_is_recorded_not_hidden(self):
        os.environ.pop("GHOST_CH_PASSWORD", None)
        r = self.api().request_erasure("cust")
        d = self.detail(r.erasure_id)
        self.assertEqual((r.status, d["clickhouse"]["status"]), ("complete", "not_configured"))
        self.assertTrue(any("Parquet" in x for x in d["not_covered"]))                 # what erasure cannot reach is on every record

    def test_legacy_events_exact_match_only(self):
        self.assertEqual(self.detail(self.api(Ch()).request_erasure("cust").erasure_id)["legacy_events"]["status"], "not_present")
        con = duckdb.connect(self.empty); con.execute("CREATE TABLE ghost_events (comm VARCHAR, path VARCHAR)"); con.execute("INSERT INTO ghost_events VALUES ('cust-tool', '/x')"); con.close()
        d = self.detail(self.api(Ch()).request_erasure("cust").erasure_id)["legacy_events"]
        self.assertEqual(d["status"], "cannot_attribute")
        con = duckdb.connect(self.empty); self.assertEqual(con.execute("SELECT count(*) FROM ghost_events").fetchone()[0], 1, "no substring deletes"); con.close()
        os.remove(self.empty)
        con = duckdb.connect(self.empty); con.execute("CREATE TABLE ghost_events (comm VARCHAR, customer_id VARCHAR)"); con.execute("INSERT INTO ghost_events VALUES ('a','cust'), ('b','cust2'), ('c','other')"); con.close()
        self.assertEqual(self.detail(self.api(Ch()).request_erasure("cust").erasure_id)["legacy_events"], {"status": "done", "rows": 1})
        con = duckdb.connect(self.empty); self.assertEqual(con.execute("SELECT count(*) FROM ghost_events").fetchone()[0], 2); con.close()

    def test_unsafe_and_reserved_customer_ids_are_refused_before_anything_happens(self):
        ch = Ch(); ch.add("cust", 1)
        for bad in ("default", "DEFAULT", "_all_", "", "a' OR 1=1 --", "x;DROP TABLE y", "a" * 200, None, "with space"):
            with self.assertRaises(ValueError, msg=repr(bad)): self.api(ch).request_erasure(bad)
        self.assertEqual(self.n("erasure_records"), 0); self.assertEqual(self.n("alerts"), 4); self.assertEqual(ch.count("cust"), 1)

    def test_record_shape_is_unchanged_and_detail_is_stored(self):
        r = self.api(Ch()).request_erasure("cust")
        self.assertEqual(set(r.to_dict()), {"erasure_id", "customer_id", "requested_at", "completed_at", "rows_deleted", "status"})
        self.assertEqual(self.api().get_status(r.erasure_id).status, "complete"); self.assertIsNone(self.api().get_status("nope"))
        self.assertEqual(set(self.detail(r.erasure_id)), {"postgres", "clickhouse", "legacy_events", "not_covered", "gaps"})

    def test_postgres_erasure_is_atomic(self):
        self.c.execute("ALTER TABLE consent_records RENAME TO consent_gone"); self.c.commit()
        r = self.api(Ch()).request_erasure("cust")
        self.assertEqual(r.status, "failed"); self.assertEqual(self.n("incidents", "tenant_id = 'cust'"), 2)   # nothing half-deleted

    def seed_response(self):
        for t in ("cust", "other"):
            self.c.execute("INSERT INTO endpoints (tenant_id, endpoint_id, hostname) VALUES (%s, 'e1', 'h')", (t,))
            pid = self.c.execute("INSERT INTO isolation_proposals (tenant_id, endpoint_id, incident_id, source, reason, requested_by, expires_at) "
                                 "VALUES (%s, 'e1', %s, 'operator', 'r', 'bob', now() + interval '1 hour') RETURNING proposal_id", (t, "inc-" + t)).fetchone()["proposal_id"]
            self.c.execute("INSERT INTO response_outcomes (tenant_id, endpoint_id, proposal_id, trigger) VALUES (%s, 'e1', %s, 'operator')", (t, pid))
            self.c.execute("INSERT INTO gcrf_recoveries (tenant_id, resource, state) VALUES (%s, %s, 'isolated')", (t, "endpoint:%s/e1" % t))
            self.c.execute("INSERT INTO command_audit (tenant_id, endpoint_id, event) VALUES (%s, 'e1', 'enqueued')", (t,))
        self.c.commit()

    def test_isolation_cases_and_recoveries_are_erased_for_that_customer_only(self):
        self.seed_response()
        r = self.api(Ch()).request_erasure("cust")
        for table in ("isolation_proposals", "response_outcomes", "gcrf_recoveries"):
            self.assertEqual((self.n(table, "tenant_id = 'cust'"), self.n(table, "tenant_id = 'other'")), (0, 1), table)
        d = self.detail(r.erasure_id)["postgres"]
        self.assertEqual((d["isolation_proposals"], d["isolation_outcomes"], d["recoveries"]), (1, 1, 1))
        self.assertEqual(r.rows_deleted, 2 + 2 + 1 + 3)                                  # incidents, alerts, consent, and the three response tables

    def test_the_endpoint_list_and_command_audit_are_kept_and_the_record_says_so(self):
        self.seed_response()
        r = self.api(Ch()).request_erasure("cust")
        self.assertEqual((self.n("endpoints", "tenant_id = 'cust'"), self.n("command_audit", "tenant_id = 'cust'")), (1, 1))
        self.assertTrue(any("endpoint list and command audit" in x for x in self.detail(r.erasure_id)["not_covered"]))

    def test_a_failure_in_the_last_step_rolls_back_the_response_history_too(self):
        self.seed_response()
        self.c.execute("ALTER TABLE gcrf_recoveries RENAME TO gcrf_gone"); self.c.commit()
        r = self.api(Ch()).request_erasure("cust")
        self.assertEqual(r.status, "failed")
        self.assertEqual((self.n("isolation_proposals", "tenant_id = 'cust'"), self.n("response_outcomes", "tenant_id = 'cust'"), self.n("alerts", "tenant_id = 'cust'")), (1, 1, 2))

if __name__ == "__main__":
    unittest.main()
