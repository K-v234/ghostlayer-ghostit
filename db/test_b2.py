"""Tests for the compliance modules and dashboard queries on PostgreSQL.
  GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_b2 -v     (from the db/ folder)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import importlib
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone

import psycopg

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for p in (HERE, ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import compliance_store as CS
import dashboard_queries as DQ
import ghostit_db as G
import stores as S

T0 = datetime(2026, 1, 1, 6, 0, tzinfo=timezone.utc)
consent_api = erasure_api = breach_notifier = audit_report = None


def fresh():
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    G.migrate(DSN)


def setUpModule():
    global consent_api, erasure_api, breach_notifier, audit_report
    fresh()
    try:
        importlib.import_module("compliance.residency_enforcer")
    except Exception:                                   # real module needs more than this test environment has
        m = types.ModuleType("compliance.residency_enforcer")
        m.get_violations = lambda limit=50: []
        m.violation_count = lambda: 0
        sys.modules["compliance.residency_enforcer"] = m
    consent_api = importlib.import_module("compliance.consent_api")
    erasure_api = importlib.import_module("compliance.erasure_api")
    breach_notifier = importlib.import_module("compliance.breach_notifier")
    audit_report = importlib.import_module("compliance.audit_report")


def inc(i, host="h1", sev="high", closed=False, upd=0):
    return dict(incident_id=i, created_at=T0, updated_at=T0 + timedelta(minutes=upd), host=host, severity=sev,
                confidence=0.9, window_type="apt", tactic_id="TA1", tactic_name="tn", technique_id="T1",
                technique_name="tq", alert_count=2, alert_ids=["a", "b"], sources=["ebpf"], summary="s", closed=closed)


class Base(unittest.TestCase):
    def setUp(self):
        fresh()
        self.c = G.connect(DSN)

    def tearDown(self):
        self.c.close()

    def n(self, table):
        return self.c.execute("SELECT count(*) AS n FROM " + table).fetchone()["n"]


class Views(Base):
    OLD_KEYS = {"incident_id", "created_at", "updated_at", "host", "severity", "confidence", "tactic_id",
                "tactic_name", "technique_id", "technique_name", "alert_count", "sources", "summary", "closed"}

    def test_payload_shape_order_limit(self):
        for k, u in (("a", 0), ("b", 5), ("c", 2)):
            S.upsert_incident(self.c, inc(k, upd=u))
        self.c.commit()
        p = DQ.incidents_payload(self.c, 50)
        self.assertEqual((p["total"], [i["incident_id"] for i in p["incidents"]]), (3, ["b", "c", "a"]))  # updated_at DESC
        i = p["incidents"][0]
        self.assertEqual(set(i), self.OLD_KEYS)
        self.assertEqual((i["sources"], i["closed"], i["alert_count"], i["confidence"]), (["ebpf"], False, 2, 0.9))
        self.assertIsInstance(i["created_at"], str)
        self.assertTrue(i["created_at"].startswith("2026-01-01 06:00:00"))
        self.assertEqual(DQ.incidents_payload(self.c, 2)["total"], 2)
        self.assertEqual(DQ.incidents_payload(self.c, 0)["total"], 1)         # clamped to at least 1
        self.assertEqual(DQ.incidents_payload(self.c, "7")["total"], 3)

    def test_open_counts(self):
        S.upsert_incident(self.c, inc("a", sev="critical"))
        S.upsert_incident(self.c, inc("b", sev="critical", closed=True))
        S.upsert_incident(self.c, inc("c", sev="high"))
        self.assertEqual(DQ.open_counts(self.c), (2, 1))
        self.assertEqual(DQ.open_counts(G.connect(DSN)), (0, 0))              # nothing committed yet by self.c


class Consent(Base):
    def test_grant_check_revoke_expire(self):
        s = consent_api.ConsentStore(dsn=DSN)
        self.assertFalse(s.is_active("c1", "behavioral_ai"))
        r = s.grant("c1", "web1", "behavioral_ai")
        self.assertTrue(s.is_active("c1", "behavioral_ai"))
        self.assertFalse(s.is_active("c1", "federated_learning"))             # purposes are separate
        self.assertFalse(s.is_active("c2", "behavioral_ai"))                  # customers are separate
        self.assertTrue(s.revoke(r.consent_id))
        self.assertFalse(s.is_active("c1", "behavioral_ai"))
        self.assertFalse(s.revoke("no-such-id"))
        s.grant("c1", "web1", "endpoint_monitoring", expires_at=datetime.now(timezone.utc) - timedelta(hours=1))
        self.assertFalse(s.is_active("c1", "endpoint_monitoring"))            # expired
        s.grant("c1", "web1", "endpoint_monitoring", expires_at=datetime.now(timezone.utc) + timedelta(days=1))
        self.assertTrue(s.is_active("c1", "endpoint_monitoring"))
        got = s.get_all("c1")
        self.assertEqual(len(got), 3)
        self.assertGreaterEqual(got[0].granted_at, got[-1].granted_at)        # newest first
        self.assertEqual(set(got[0].to_dict()), {"consent_id", "customer_id", "entity", "purpose", "granted",
                                                 "granted_at", "expires_at", "revoked_at"})


class Breach(Base):
    def test_register_and_sla_window(self):
        b = breach_notifier.BreachNotifier(dsn=DSN)
        sent = []
        b._send_notification = lambda r: sent.append(r.breach_id)
        r = b.register_breach("i1", "c1", "dpo@example.com", "critical", "summary")
        self.assertEqual(b.pending_count(), 1)
        self.assertAlmostEqual((r.notification_due - r.detected_at).total_seconds(), 72 * 3600, delta=1)
        b._check_pending()
        self.assertEqual((sent, b.pending_count()), ([r.breach_id], 0))       # sent as soon as seen, and marked
        b._check_pending()
        self.assertEqual(len(sent), 1)                                        # never sent twice
        row = self.c.execute("SELECT notified, notified_at FROM breach_records").fetchone()
        self.assertTrue(row["notified"] and row["notified_at"] is not None)

    def test_failed_send_stays_pending(self):
        b = breach_notifier.BreachNotifier(dsn=DSN)
        b._send_notification = lambda r: False
        b.register_breach("i1", "c1", "dpo@example.com", "high", "x")
        b._check_pending()
        self.assertEqual(b.pending_count(), 1)                                # not marked notified when email failed

    def test_notification_failure_still_logs_record(self):
        b = breach_notifier.BreachNotifier(dsn=DSN, smtp_host="127.0.0.1", smtp_port=1)
        home = tempfile.mkdtemp()
        os.makedirs(home + "/ghostlayer/data")
        old = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            r = b.register_breach("i1", "c1", "dpo@example.com", "high", "x")
            b._send_notification(r)                                           # smtp refused -> jsonl fallback
        finally:
            os.environ["HOME"] = old
        self.assertTrue(os.path.exists(home + "/ghostlayer/data/breach_notifications.jsonl"))


class Erasure(Base):
    def test_erases_customer_only_and_keeps_legal_records(self):
        for k, h in (("i1", "cust"), ("i2", "cust"), ("i3", "other")):
            S.upsert_incident(self.c, dict(inc(k, host="web-1"), tenant_id=h))
        for k, h, i in (("a1", "cust", "i1"), ("a2", "cust", "i1"), ("a3", "other", "i3")):
            S.upsert_alert(self.c, dict(alert_id=k, incident_id=i, source="ebpf", severity="high", ts=T0, host="web-1", tenant_id=h))
        self.c.commit()
        cons = consent_api.ConsentStore(dsn=DSN)
        cons.grant("cust", "web1", "behavioral_ai")
        cons.grant("other", "web2", "behavioral_ai")
        bn = breach_notifier.BreachNotifier(dsn=DSN)
        bn.register_breach("i1", "cust", "dpo@example.com", "high", "s")
        ev = os.path.join(tempfile.mkdtemp(), "events.db")                     # no ghost_events table: events step fails softly
        api = erasure_api.ErasureAPI(dsn=DSN, events_db=ev)
        r = api.request_erasure("cust")
        self.assertEqual((r.status, r.rows_deleted), ("complete", 2 + 2 + 1))   # 2 incidents + 2 alerts + 1 consent
        self.assertIsNotNone(r.completed_at)
        self.assertEqual((self.n("incidents"), self.n("alerts"), self.n("consent_records")), (1, 1, 1))
        self.assertEqual(self.n("breach_records"), 1)                          # legal record kept
        self.assertEqual(api.get_status(r.erasure_id).status, "complete")
        self.assertIsNone(api.get_status("nope"))
        self.assertEqual(set(r.to_dict()), {"erasure_id", "customer_id", "requested_at", "completed_at",
                                            "rows_deleted", "status"})

    def test_postgres_erasure_is_atomic(self):
        S.upsert_incident(self.c, dict(inc("i1", host="web-1"), tenant_id="cust"))
        self.c.commit()
        self.c.execute("ALTER TABLE consent_records RENAME TO consent_gone")   # make the 3rd delete fail
        self.c.commit()
        with self.assertRaises(psycopg.Error):
            with G.connect(DSN) as con:
                CS.erase_customer(con, "cust")
        self.assertEqual(self.n("incidents"), 1)                               # nothing was half-deleted


class Audit(Base):
    def test_report_reads_postgres(self):
        cons = consent_api.ConsentStore(dsn=DSN)
        cons.grant("c9", "web1", "behavioral_ai")
        bn = breach_notifier.BreachNotifier(dsn=DSN)
        bn.register_breach("i1", "c9", "dpo@example.com", "high", "s")
        with G.connect(DSN) as con:
            CS.start_erasure(con, dict(erasure_id="e1", customer_id="c9", requested_at=T0, completed_at=None,
                                       rows_deleted=0, status="pending"))
            CS.finish_erasure(con, "e1", 4, T0)
        audit_report.REPORT_DIR = tempfile.mkdtemp()
        rep = audit_report.generate_report("c9")
        self.assertEqual(rep["consent_management"]["total_records"], 1)
        self.assertEqual(rep["breach_notifications"]["total_breaches"], 1)
        self.assertFalse(rep["breach_notifications"]["sla_72h_met"])           # registered, not yet notified
        self.assertEqual(rep["right_to_erasure"]["requests"][0]["rows_deleted"], 4)
        self.assertEqual(rep["overall_status"], "COMPLIANT")
        self.assertEqual(len(os.listdir(audit_report.REPORT_DIR)), 1)          # report file saved


if __name__ == "__main__":
    unittest.main()
