"""Tests for the PostgreSQL layer. Needs a database:  GHOST_PG_DSN=postgresql://... python -m unittest test_db -v
WARNING: drops and recreates schema 'public' in that database -- use a scratch database."""
import json
import os
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone

import duckdb
import psycopg

import ghostit_db as G
import import_duckdb
import stores as S

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")
T0 = datetime(2026, 1, 1, 6, 0, tzinfo=timezone.utc)


def fresh():
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    G.migrate(DSN)


def inc(i="i1", updated=T0, closed=False, host="h1", **kw):
    d = dict(incident_id=i, created_at=T0, updated_at=updated, host=host, severity="high", confidence=0.9,
             window_type="apt", tactic_id="TA0001", tactic_name="Initial Access", technique_id="T1190",
             technique_name="Exploit", alert_count=1, alert_ids=["a1"], sources=["ebpf"], summary="s",
             closed=closed)
    d.update(kw)
    return d


class Base(unittest.TestCase):
    def setUp(self):
        os.environ["GHOST_PG_DSN"] = DSN
        fresh()
        self.c = G.connect(DSN)

    def tearDown(self):
        self.c.close()


class Migrations(Base):
    def test_idempotent_and_checksum_guard(self):
        self.assertEqual(G.migrate(DSN), [])                       # second run applies nothing
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "0001_x.sql"), "w") as f:
            f.write("CREATE TABLE t1(a int);")
        old = G.MIGRATIONS_DIR
        try:
            G.MIGRATIONS_DIR = type(old)(d)
            self.assertEqual(G.migrate(DSN), ["0001_x"])
            with open(os.path.join(d, "0001_x.sql"), "w") as f:
                f.write("CREATE TABLE t1(a int, b int);")
            with self.assertRaises(RuntimeError):
                G.migrate(DSN)
        finally:
            G.MIGRATIONS_DIR = old

    def test_failed_migration_leaves_nothing_behind(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "0002_bad.sql"), "w") as f:
            f.write("CREATE TABLE ok_tbl(a int); SELECT 1/0;")
        old = G.MIGRATIONS_DIR
        try:
            G.MIGRATIONS_DIR = type(old)(d)
            with self.assertRaises(psycopg.Error):
                G.migrate(DSN)
        finally:
            G.MIGRATIONS_DIR = old
        r = self.c.execute("SELECT to_regclass('ok_tbl') AS t").fetchone()["t"]
        self.assertIsNone(r)
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM schema_migrations WHERE version='0002_bad'")
                         .fetchone()["n"], 0)


class Incidents(Base):
    def test_upsert_read_close(self):
        self.assertEqual(S.upsert_incident(self.c, inc()), "inserted")
        self.assertEqual(S.upsert_incident(self.c, inc(updated=T0 + timedelta(minutes=1), alert_count=3)), "updated")
        r = S.get_incident(self.c, "i1")
        self.assertEqual(r["alert_count"], 3)
        self.assertEqual(r["alert_ids"], ["a1"])                    # jsonb round-trips as a list
        self.assertEqual(S.incident_count(self.c), 1)
        self.assertEqual(len(S.open_incidents(self.c)), 1)
        self.assertTrue(S.close_incident(self.c, "i1"))
        self.assertEqual(S.incident_count(self.c, closed=False), 0)
        self.assertEqual(S.open_incidents(self.c), [])

    def test_only_if_newer_never_overwrites_newer(self):
        S.upsert_incident(self.c, inc(updated=T0 + timedelta(hours=1), summary="new"))
        self.assertEqual(S.upsert_incident(self.c, inc(updated=T0, summary="old"), only_if_newer=True), "skipped")
        self.assertEqual(S.get_incident(self.c, "i1")["summary"], "new")

    def test_filters_range_stale_erase(self):
        S.upsert_incident(self.c, inc("a", host="h1"))
        S.upsert_incident(self.c, inc("b", host="h2", severity="critical"))
        self.assertEqual([r["incident_id"] for r in S.open_incidents(self.c, host="h2")], ["b"])
        self.assertEqual([r["incident_id"] for r in S.open_incidents(self.c, severity="critical")], ["b"])
        self.assertEqual(len(S.incidents_in_range(self.c, T0 - timedelta(hours=1), T0 + timedelta(hours=1))), 2)
        self.assertEqual(S.close_stale(self.c, hours=4), 2)         # both are months old
        S.upsert_alert(self.c, dict(alert_id="x", incident_id="a", source="ebpf", severity="high", ts=T0, host="h1"))
        self.assertEqual(S.erase_host(self.c, "h1"), {"incidents": 1, "alerts": 1})
        self.assertEqual(S.incident_count(self.c), 1)

    def test_alerts_idempotent_and_bad_json_survives(self):
        a = dict(alert_id="x1", incident_id="i1", source="ebpf", severity="high", ts=T0, raw_json="{not json")
        self.assertTrue(S.upsert_alert(self.c, a))
        self.assertFalse(S.upsert_alert(self.c, a))
        self.assertEqual(self.c.execute("SELECT raw_json FROM alerts").fetchone()["raw_json"], {})


class Endpoints(Base):
    def test_register_refresh_status(self):
        r1 = S.upsert_endpoint(self.c, "t1", "e1", hostname="web1", platform="linux", attributes={"a": 1})
        time.sleep(0.01)
        r2 = S.upsert_endpoint(self.c, "t1", "e1", agent_version="2.0", attributes={"b": 2})
        self.assertEqual(r2["first_seen"], r1["first_seen"])
        self.assertGreater(r2["last_seen"], r1["last_seen"])
        self.assertEqual((r2["hostname"], r2["platform"], r2["agent_version"]), ("web1", "linux", "2.0"))
        self.assertEqual(r2["attributes"], {"a": 1, "b": 2})
        self.assertTrue(S.set_endpoint_status(self.c, "t1", "e1", "isolated"))
        self.assertEqual([e["endpoint_id"] for e in S.list_endpoints(self.c, "t1", "isolated")], ["e1"])
        self.assertEqual(S.list_endpoints(self.c, "t2"), [])
        self.c.commit()
        with self.assertRaises(psycopg.errors.CheckViolation):
            S.set_endpoint_status(self.c, "t1", "e1", "bogus")


class Policies(Base):
    def test_versions_one_active_rollback(self):
        self.assertEqual(S.publish_policy(self.c, "t1", "ransomware", {"mode": "alert"}, "kv"), 1)
        self.assertEqual(S.publish_policy(self.c, "t1", "ransomware", {"mode": "isolate"}), 2)
        self.assertEqual(S.active_policy(self.c, "t1", "ransomware")["body"], {"mode": "isolate"})
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM policies WHERE active").fetchone()["n"], 1)
        S.activate_policy(self.c, "t1", "ransomware", 1)
        self.assertEqual(S.active_policy(self.c, "t1", "ransomware")["version"], 1)
        with self.assertRaises(ValueError):
            S.activate_policy(self.c, "t1", "ransomware", 9)
        self.assertEqual(S.publish_policy(self.c, "t1", "other", {}), 1)   # versions are per policy name

    def test_concurrent_publish_gets_distinct_versions(self):
        out, errs = [], []

        def go():
            try:
                with G.connect(DSN) as c:
                    out.append(S.publish_policy(c, "t1", "p", {"x": 1}))
            except Exception as e:
                errs.append(e)
        ts = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        self.assertEqual(sorted(out), list(range(1, 9)))


class Commands(Base):
    def setUp(self):
        super().setUp()
        S.upsert_endpoint(self.c, "t1", "e1")
        self.c.commit()

    def test_lifecycle(self):
        cid = S.enqueue_command(self.c, "t1", "e1", "isolate_host", {"reason": "ransomware"}, "gcrf")
        row = S.claim_commands(self.c, "t1", "e1")[0]
        self.assertEqual((str(row["command_id"]), row["status"], row["payload"]), (cid, "sent", {"reason": "ransomware"}))
        self.assertEqual(S.claim_commands(self.c, "t1", "e1"), [])           # already handed out
        self.assertTrue(S.complete_command(self.c, cid, True, {"isolated": True}))
        self.assertFalse(S.complete_command(self.c, cid, True))               # cannot complete twice
        self.assertEqual(self.c.execute("SELECT status, result FROM commands").fetchone(),
                         {"status": "done", "result": {"isolated": True}})

    def test_unknown_endpoint_rejected_and_other_endpoint_isolated(self):
        self.c.commit()
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            S.enqueue_command(self.c, "t1", "nope", "x")
        self.c.rollback()
        S.upsert_endpoint(self.c, "t1", "e2")
        S.enqueue_command(self.c, "t1", "e2", "x")
        self.assertEqual(S.claim_commands(self.c, "t1", "e1"), [])           # e1 never sees e2's commands

    def test_expiry_cancel_complete_requires_sent(self):
        c1 = S.enqueue_command(self.c, "t1", "e1", "a", ttl_seconds=-1)
        c2 = S.enqueue_command(self.c, "t1", "e1", "b")
        c3 = S.enqueue_command(self.c, "t1", "e1", "c")
        self.assertEqual([str(r["command_id"]) for r in S.claim_commands(self.c, "t1", "e1")], [c2, c3])  # c1 expired
        self.assertEqual(S.expire_commands(self.c), 1)
        self.assertTrue(S.cancel_command(self.c, c3))
        self.assertFalse(S.complete_command(self.c, c1, True))                # expired cannot complete
        st = {str(r["command_id"]): r["status"] for r in self.c.execute("SELECT * FROM commands").fetchall()}
        self.assertEqual(st, {c1: "expired", c2: "sent", c3: "cancelled"})

    def test_concurrent_claims_never_overlap(self):
        for i in range(60):
            S.enqueue_command(self.c, "t1", "e1", "k%d" % i)
        self.c.commit()
        got, errs = [], []

        def worker():
            try:
                with G.connect(DSN) as c:
                    while True:
                        rows = S.claim_commands(c, "t1", "e1", limit=7)
                        c.commit()
                        if not rows:
                            return
                        got.extend(str(r["command_id"]) for r in rows)
            except Exception as e:
                errs.append(e)
        ts = [threading.Thread(target=worker) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        self.assertEqual(len(got), 60)
        self.assertEqual(len(set(got)), 60)                                   # no command handed out twice


class Importer(Base):
    def _duck(self, rows_inc, rows_alr):
        p = os.path.join(tempfile.mkdtemp(), "ghostit_incidents.duckdb")
        d = duckdb.connect(p)
        d.execute("""CREATE TABLE incidents (incident_id VARCHAR PRIMARY KEY, created_at TIMESTAMPTZ NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL, host VARCHAR NOT NULL DEFAULT '', severity VARCHAR NOT NULL,
            confidence DOUBLE NOT NULL, window_type VARCHAR NOT NULL, tactic_id VARCHAR NOT NULL,
            tactic_name VARCHAR NOT NULL, technique_id VARCHAR NOT NULL, technique_name VARCHAR NOT NULL,
            alert_count INTEGER NOT NULL DEFAULT 0, alert_ids JSON NOT NULL DEFAULT '[]',
            sources JSON NOT NULL DEFAULT '[]', summary VARCHAR NOT NULL DEFAULT '', closed BOOLEAN NOT NULL DEFAULT FALSE)""")
        d.execute("""CREATE TABLE alerts (alert_id VARCHAR PRIMARY KEY, incident_id VARCHAR, source VARCHAR NOT NULL,
            severity VARCHAR NOT NULL, ts TIMESTAMPTZ NOT NULL, pid INTEGER NOT NULL DEFAULT 0,
            host VARCHAR NOT NULL DEFAULT '', comm VARCHAR NOT NULL DEFAULT '', reason VARCHAR NOT NULL DEFAULT '',
            event_type VARCHAR NOT NULL DEFAULT '', raw_json JSON NOT NULL DEFAULT '{}')""")
        for r in rows_inc:
            d.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", r)
        for r in rows_alr:
            d.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?)", r)
        d.close()
        return p

    @staticmethod
    def _i(i, upd, summary, closed=False):
        return (i, T0, upd, "h1", "high", 0.8, "apt", "TA1", "tn", "T1", "tq", 2,
                json.dumps(["a1", "a2"]), json.dumps(["ebpf"]), summary, closed)

    @staticmethod
    def _a(i, inc_id="i1"):
        return (i, inc_id, "ebpf", "high", T0, 42, "h1", "bash", "why", "exec", json.dumps({"k": "v"}))

    def test_import_merge_and_rerun(self):
        # file A (the container volume) and file B (the host path the dashboard used) disagree
        a = self._duck([self._i("i1", T0 + timedelta(minutes=5), "from A, newer"), self._i("i2", T0, "only A")],
                       [self._a("x1"), self._a("x2")])
        b = self._duck([self._i("i1", T0, "from B, older"), self._i("i3", T0, "only B", True)],
                       [self._a("x2"), self._a("x3", "i3")])
        os.environ["GHOST_PG_DSN"] = DSN
        import_duckdb.main([a, b, "/no/such/file.duckdb"])
        self.assertEqual(S.incident_count(self.c), 3)
        self.assertEqual(S.get_incident(self.c, "i1")["summary"], "from A, newer")        # newest wins
        self.assertEqual(S.get_incident(self.c, "i3")["closed"], True)
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"], 3)  # x2 deduplicated
        r = self.c.execute("SELECT * FROM alerts WHERE alert_id='x1'").fetchone()
        self.assertEqual((r["pid"], r["comm"], r["raw_json"], r["ts"]), (42, "bash", {"k": "v"}, T0))
        before = self.c.execute("SELECT count(*) AS n, max(updated_at) AS m FROM incidents").fetchone()
        import_duckdb.main([b, a])                                                        # order irrelevant, rerun harmless
        self.assertEqual(S.get_incident(self.c, "i1")["summary"], "from A, newer")
        self.c.commit()
        self.assertEqual(self.c.execute("SELECT count(*) AS n, max(updated_at) AS m FROM incidents").fetchone(), before)

    def test_dry_run_changes_nothing(self):
        a = self._duck([self._i("i1", T0, "x")], [self._a("x1")])
        import_duckdb.main(["--dry-run", a])
        self.c.commit()
        self.assertEqual(S.incident_count(self.c), 0)

    def test_live_file_with_wal_is_not_disturbed(self):
        a = self._duck([self._i("i1", T0, "x")], [])
        holder = duckdb.connect(a)                                # simulates a service holding the file open
        holder.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", self._i("i9", T0, "late"))
        import_duckdb.main([a])
        holder.close()
        self.assertGreaterEqual(S.incident_count(self.c), 1)


if __name__ == "__main__":
    unittest.main()
