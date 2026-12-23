import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "db"))

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.testclient import TestClient

import ghostcore
import ghostit_db
from test_ghostgraph import Local

TENANT_PERMS = ["alerts:read", "incidents:read", "endpoints:read", "audit:read", "commands:request"]
SESS = {"op": {"username": "admin", "user_id": "u-op", "tenant_id": None, "permissions": ["tenants:manage", "federated:read", "healing:operate"]},
        "ten": {"username": "bob", "user_id": "u-ten", "tenant_id": "acme", "permissions": TENANT_PERMS}}
bearer = HTTPBearer(auto_error=False)


def verify(cred: HTTPAuthorizationCredentials = Depends(bearer)):
    if not cred or cred.credentials not in SESS:
        raise HTTPException(401, "Not authenticated")
    return SESS[cred.credentials]


ALERTS = [{"id": i, "type": "detection", "comm": "c%d" % (i % 2), "score": 95 if i % 3 == 0 else 50, "reasons": ["R%d" % i], "received_at": 1000 + i,
           "customer_id": "acme" if i % 2 else "other"} for i in range(1, 301)]


def scope(rows, tenant):
    return [a for a in rows if a.get("customer_id") == tenant]


def drive(gen):
    async def run():
        return [x async for x in gen]
    return asyncio.run(run())


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ghostit_db.migrate()
        with ghostit_db.pool().connection() as c:       # repair approval looks the approver up in users (user_id is a uuid)
            r = c.execute("SELECT user_id FROM users WHERE username = 'admin'").fetchone()
            if r is None:
                r = c.execute("INSERT INTO users (username, tenant_id, password_hash, display_name, must_change_password, created_by) "
                              "VALUES ('admin', NULL, 'x', '', false, 'test') RETURNING user_id").fetchone()
            SESS["op"]["user_id"] = str(r["user_id"])
            for t in ("acme", "other"):                  # approvals.tenant_id references tenants
                c.execute("INSERT INTO tenants (tenant_id, name) VALUES (%s, %s) ON CONFLICT DO NOTHING", (t, t))
            r2 = c.execute("SELECT user_id FROM users WHERE username = 'approver2'").fetchone()   # the two-person rule needs a second operator
            if r2 is None:
                r2 = c.execute("INSERT INTO users (username, tenant_id, password_hash, display_name, must_change_password, created_by) "
                               "VALUES ('approver2', NULL, 'x', '', false, 'test') RETURNING user_id").fetchone()
                c.execute("INSERT INTO user_roles (user_id, role, granted_by) VALUES (%s, 'platform_admin', 'test') ON CONFLICT DO NOTHING", (r2["user_id"],))
            SESS["op2b"] = {"username": "approver2", "user_id": str(r2["user_id"]), "tenant_id": None, "permissions": ["healing:operate"]}
        app = FastAPI()
        cls.ch = Local()
        cls.focus = cls.ch.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, reasons="C2 beacon", cust="acme", t=1000)
        cls.ch.add(200, 100, "bash", cust="acme", t=999)
        cls.foreign = cls.ch.add(500, 1, "x", typ="detection", kind="alert", alert=True, score=80, reasons="other tenant", cust="other", mach="m9", t=1000)
        app.include_router(ghostcore.build_router(verify, ghostit_db.pool().connection, lambda n, t=None: list(ALERTS)[-n:], scope, poll=0.01, ch=cls.ch))
        cls.c = TestClient(app)

    def get(self, path, who="op", **kw):
        return self.c.get(path, headers={"Authorization": "Bearer " + who}, **kw)

    def test_endpoint_profile_route_is_tenant_scoped(self):
        self.ch.add(9, 1, "app", cust="acme", mach="vm-a", t=1000)
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM endpoints")
            c.execute("INSERT INTO endpoints (tenant_id, endpoint_id, hostname, platform, agent_version, cert_fingerprint) VALUES ('acme', 'vm-a', 'h', 'linux', '1', 'f1')")
            c.execute("INSERT INTO endpoints (tenant_id, endpoint_id, hostname, platform, agent_version, cert_fingerprint) VALUES ('other', 'vm-b', 'h2', 'linux', '1', 'f2')")
        ok = self.get("/api/v2/endpoints/vm-a/profile", "ten").json()
        self.assertEqual(ok["endpoint"]["endpoint_id"], "vm-a"); self.assertTrue(ok["profile"]["has_telemetry"])
        self.assertEqual(self.get("/api/v2/endpoints/vm-b/profile", "ten").status_code, 404)           # another tenant's endpoint
        self.assertEqual(self.get("/api/v2/endpoints/vm-b/profile?tenant=acme", "ten").status_code, 404)  # a tenant cannot name another tenant
        self.assertEqual(self.get("/api/v2/endpoints/vm-b/profile?tenant=other").status_code, 403)       # platform operators have no tenant data access
        self.assertEqual(self.get("/api/v2/endpoints/vm-b/profile").status_code, 403)
        self.assertEqual(self.c.get("/api/v2/endpoints/vm-a/profile").status_code, 401)

    def test_compliance_overview_is_tenant_scoped_and_derives_status(self):
        with ghostit_db.pool().connection() as c:
            for t in ("consent_records", "breach_records", "erasure_records"): c.execute("DELETE FROM " + t)
            ins = "INSERT INTO consent_records (consent_id, customer_id, entity, purpose, granted, granted_at, expires_at, revoked_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)"
            c.execute(ins, ("c1", "acme", "app", "analytics", True, "2026-01-01", None, None))
            c.execute(ins, ("c2", "acme", "app", "analytics", True, "2026-02-01", None, "2026-03-01"))       # newer record: revoked wins over the older grant
            c.execute(ins, ("c3", "acme", "app", "marketing", True, "2026-01-01", "2026-02-01", None))        # expired
            c.execute(ins, ("c4", "other", "app", "analytics", True, "2026-01-01", None, None))
            b = "INSERT INTO breach_records (breach_id, incident_id, customer_id, dpo_email, detected_at, notification_due, severity, summary, notified) VALUES (%s,'i',%s,'d@x',now(),%s,'high','s',%s)"
            c.execute(b, ("b1", "acme", "2020-01-01", False)); c.execute(b, ("b2", "acme", "2999-01-01", False))
            c.execute(b, ("b3", "acme", "2020-01-01", True)); c.execute(b, ("b4", "other", "2020-01-01", False))
            c.execute("INSERT INTO breach_records (breach_id, incident_id, customer_id, dpo_email, detected_at, notification_due, severity, summary) VALUES ('b5','i','acme','d@x',now(), now() + interval '2 hours','high','s')")
            c.execute("INSERT INTO erasure_records (erasure_id, customer_id, requested_at, status, detail) VALUES ('e1','acme','2026-01-01','failed','{\"clickhouse\": {\"status\": \"failed\", \"reason\": \"boom\"}, \"not_covered\": [\"backups\"]}'), ('e2','other','2026-01-01','complete','{}')")
        mine = self.get("/api/v2/compliance/overview", "ten").json()
        self.assertEqual({x["customer_id"] for x in mine["consents"] + mine["breaches"] + mine["erasures"]}, {"acme"})
        st = {(x["purpose"]): x["state"] for x in mine["consents"]}
        self.assertEqual(st, {"analytics": "revoked", "marketing": "expired"})
        self.assertEqual({x["breach_id"]: x["status"] for x in mine["breaches"]}, {"b1": "overdue", "b2": "pending", "b3": "notified", "b5": "due_soon"})
        self.assertEqual(mine["breach_counts"], {"overdue": 1, "pending": 1, "notified": 1, "due_soon": 1})
        self.assertTrue(mine["known_gaps"])
        self.assertEqual(mine["erasures"][0]["detail"]["clickhouse"]["reason"], "boom")                  # the record says what actually happened
        self.assertEqual(self.get("/api/v2/compliance/overview").status_code, 403)                        # no all-tenants view for the operator
        self.assertEqual(self.c.get("/api/v2/compliance/overview").status_code, 401)

    def test_customer_guard_for_compliance_routes(self):
        g = ghostcore.require_customer_access
        g(None, "acme", operator_only=True); g(None, "anyone")                    # the operator may act on any customer
        g("acme", "acme")                                                          # a tenant may read or change only itself
        for args in (("acme", "other"), ("acme", ""), ("acme", None), ("acme", "acme", True), ("acme", "other", True)):
            with self.assertRaises(Exception) as cm:
                g(*args)
            self.assertEqual(cm.exception.status_code, 403, args)

    def test_repair_decisions(self):
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM gcrf_recoveries")
            ids = [c.execute("INSERT INTO gcrf_recoveries (tenant_id, resource, state) VALUES ('acme', 'svc', 'awaiting_approval') RETURNING recovery_id::text AS i").fetchone()["i"] for _ in range(3)]
            done = c.execute("INSERT INTO gcrf_recoveries (tenant_id, resource, state) VALUES ('acme', 'svc', 'committed') RETURNING recovery_id::text AS i").fetchone()["i"]
        url = lambda i: "/api/v2/healing/recoveries/%s/decision" % i
        post = lambda i, body, who="op": self.c.post(url(i), json=body, headers={"Authorization": "Bearer " + who})
        self.assertEqual(post(ids[0], {"decision": "approve"}, "ten").status_code, 403)          # a tenant cannot approve repairs
        self.assertEqual(self.c.post(url(ids[0]), json={"decision": "approve"}).status_code, 401)
        self.assertEqual(post("not-a-uuid", {"decision": "approve"}).status_code, 422)
        self.assertEqual(post(ids[0], {"decision": "destroy"}).status_code, 422)
        self.assertEqual(post(ids[0], {"decision": "approve"}).json()["state"], "awaiting_second_approver")   # two-person rule: the first approval only opens the request
        self.assertEqual(post(ids[0], {"decision": "approve"}).status_code, 409)                  # a decision cannot be repeated
        self.assertEqual(post(ids[0], {"decision": "approve"}, "op2b").json()["state"], "approved")      # a different operator completes it
        self.assertEqual(post(ids[0], {"decision": "approve"}, "op2b").status_code, 409)                 # and a decision cannot be repeated
        self.assertEqual(post(done, {"decision": "approve"}).status_code, 409)                    # only awaiting repairs can be decided
        self.assertEqual(post(ids[1], {"decision": "reject", "note": "wrong host"}).json()["state"], "aborted")
        with ghostit_db.pool().connection() as c:
            a = c.execute("SELECT state, approved_by FROM gcrf_recoveries WHERE recovery_id = %s", (ids[0],)).fetchone()
            b = c.execute("SELECT state, reason, finished_at FROM gcrf_recoveries WHERE recovery_id = %s", (ids[1],)).fetchone()
        self.assertEqual((a["state"], a["approved_by"]), ("approved", "admin + approver2"))
        self.assertEqual(b["state"], "aborted"); self.assertIn("wrong host", b["reason"]); self.assertIsNotNone(b["finished_at"])

    def test_timeline_route_scoped(self):
        r = self.get("/api/v2/investigation/timeline?alert_id=%d" % self.focus, who="ten")
        self.assertEqual(r.status_code, 200); self.assertTrue(any(e["id"] == self.focus for e in r.json()["events"]))
        self.assertEqual(self.get("/api/v2/investigation/timeline?alert_id=%d" % self.foreign, who="ten").status_code, 404)
        self.assertEqual(self.get("/api/v2/investigation/timeline?alert_id=%d" % self.foreign).status_code, 403)
        self.assertEqual(self.c.get("/api/v2/investigation/timeline?alert_id=1").status_code, 401)

    def test_unauthenticated_is_refused_on_every_route(self):
        for p in ("/api/v2/me", "/api/v2/alerts", "/api/v2/stream", "/api/v2/fl/overview", "/api/v2/healing/overview"):
            self.assertEqual(self.c.get(p).status_code, 401, p)
        self.assertEqual(self.c.get("/api/v2/me?token=op").status_code, 401, "a token in the URL must not authenticate")

    def test_me_reports_role(self):
        self.assertEqual(self.get("/api/v2/me").json()["role"], "operator")
        self.assertEqual(self.get("/api/v2/me", "ten").json(), {"username": "bob", "tenant": "acme", "role": "tenant"})

    def test_alert_pages_are_newest_first_scoped_and_complete(self):
        seen, cursor = [], 0
        while True:
            j = self.get("/api/v2/alerts?limit=40&cursor=%d" % cursor, "ten").json()
            seen += [a["id"] for a in j["items"]]
            if not j["next_cursor"]:
                break
            cursor = j["next_cursor"]
        want = sorted((a["id"] for a in ALERTS[-500:] if a["customer_id"] == "acme"), reverse=True)
        self.assertEqual(seen, want)
        self.assertEqual(self.get("/api/v2/alerts?limit=0").status_code, 422)

    def test_stream_envelopes_are_minimal_collapse_and_resume(self):
        out = drive(ghostcore.stream_events(lambda: scope(ALERTS, "acme")[:10], 0, "acme", poll=0, max_loops=2))
        self.assertTrue(out[0].startswith("event: sync"))
        data = [json.loads(x.split("data: ", 1)[1]) for x in out[1:] if x.startswith("id:")]
        self.assertTrue(data and all(d["v"] == 1 and d["tenant"] == "acme" for d in data))
        self.assertEqual({tuple(sorted(d)) for d in data}, {tuple(sorted(("count", "ref", "score", "seq", "severity", "title", "tenant", "ts", "type", "v")))})
        self.assertNotIn("file", json.dumps(data), "the stream must not carry raw detail")
        self.assertEqual(len(data), 1)                                                   # all share (detection, c1): one envelope with a count
        self.assertEqual(data[0]["count"], 10)
        again = drive(ghostcore.stream_events(lambda: scope(ALERTS, "acme")[:10], data[0]["seq"], "acme", poll=0, max_loops=2))
        self.assertFalse([x for x in again if x.startswith("id:")], "resume from the last id must not replay")

    def test_fl_overview_only_for_operators_and_never_leaks_keys(self):
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM fl_updates"); c.execute("DELETE FROM fl_privacy"); c.execute("DELETE FROM fl_rounds"); c.execute("DELETE FROM fl_events")
            c.execute("DELETE FROM fl_models"); c.execute("DELETE FROM fl_clients")
            c.execute("INSERT INTO fl_clients (client_id, tenant_id, public_key) VALUES ('fl-1','tenant-1','deadbeef')")
            c.execute("INSERT INTO fl_models (model_version, params, params_sha256, norm_mean, norm_std, reference_version, reference_root, statement, signature, signer) "
                      "VALUES (1, ''::bytea, 'abc123', ''::bytea, ''::bytea, 'ref-1', 'root', 'stmt', 'sig', 'signerkey')")
            c.execute("INSERT INTO fl_rounds (base_version, base_sha256, state, spec, reason) VALUES (1, 'abc123', 'failed', '{\"min_clients\": 3}', 'cohort too small')")
            c.execute("INSERT INTO fl_events (event, client_id, detail) VALUES ('update_refused', 'fl-1', '{\"reason\": \"bad signature\"}')")
        self.assertEqual(self.get("/api/v2/fl/overview", "ten").status_code, 403)
        j = self.get("/api/v2/fl/overview").json()
        self.assertEqual(j["clients"][0]["client_id"], "fl-1")
        self.assertEqual(j["rounds"][0]["reason"], "cohort too small")
        self.assertEqual(j["refusals"][0]["why"], "bad signature")
        self.assertNotIn("deadbeef", json.dumps(j))
        self.assertNotIn("public_key", json.dumps(j))

    def test_graph_and_event_routes_are_tenant_scoped(self):
        g = self.get("/api/v2/investigation/graph?alert_id=%d" % self.focus, "ten")
        self.assertEqual(g.status_code, 200); self.assertEqual(g.json()["focus"]["pid"], 300)
        self.assertEqual(self.get("/api/v2/events/%d" % self.focus, "ten").json()["comm"], "curl")
        for who, code in (("op", 403),):
            self.assertEqual(self.get("/api/v2/events/%d" % self.focus, who).status_code, code)
        SESS["ten2"] = {"username": "eve", "user_id": "u-ten2", "tenant_id": "other", "permissions": TENANT_PERMS}
        self.assertEqual(self.get("/api/v2/investigation/graph?alert_id=%d" % self.focus, "ten2").status_code, 404)
        self.assertEqual(self.get("/api/v2/events/%d" % self.focus, "ten2").status_code, 404)
        self.assertEqual(self.get("/api/v2/investigation/graph?alert_id=1&window=5").status_code, 422)
        self.assertEqual(self.c.get("/api/v2/investigation/graph?alert_id=1").status_code, 401)

    def test_incident_alerts_are_tenant_scoped(self):
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM alerts")
            for aid, t in (("a1", "acme"), ("a2", "other")):
                c.execute("INSERT INTO alerts (alert_id, incident_id, tenant_id, source, severity, ts) VALUES (%s, 'inc1', %s, 's', 'high', now())", (aid, t))
        self.assertEqual([a["alert_id"] for a in self.get("/api/v2/incidents/inc1/alerts", "ten").json()["alerts"]], ["a1"])
        self.assertEqual(self.get("/api/v2/incidents/inc1/alerts").status_code, 403)

    def test_incident_alerts_carry_the_source_event_id(self):
        # Postgres alert ids are UUIDs and its raw ids come from another numbering; the evidence graph needs the id of the stored
        # ClickHouse alert row, found by tenant + machine + pid + rule title + time.
        with ghostit_db.pool().connection() as c:
            now = c.execute("SELECT extract(epoch FROM now()) AS e").fetchone()["e"]
            c.execute("DELETE FROM alerts")
            for aid, pid, host, tenant in (("u1", 777001, "mx-evt", "acme"), ("u2", 777002, "mx-evt", "acme"), ("u3", 777001, "mx-evt", "other")):
                c.execute("INSERT INTO alerts (alert_id, incident_id, tenant_id, source, severity, ts, pid, host, comm, reason, event_type, raw_json) "
                          "VALUES (%s, 'inc2', %s, 's', 'high', now(), %s, %s, 'python3', 'Interpreter Outbound Connection', 'detection', '{}'::jsonb)", (aid, tenant, pid, host))
        t0 = int(now) + 2
        hit = self.ch.add(777001, 1, "detection:R004", typ="detection", kind="alert", alert=True, score=100, t=t0, cust="acme", mach="mx-evt",
                          reasons='["R004", "Interpreter Outbound Connection"]')
        self.ch.add(777002, 1, "detection:R004", typ="detection", kind="alert", alert=True, t=t0 + 600, cust="acme", mach="mx-evt",
                    reasons='["R004", "Interpreter Outbound Connection"]')        # right pid, wrong time: no match
        got = {a["alert_id"]: a["event_id"] for a in self.get("/api/v2/incidents/inc2/alerts", "ten").json()["alerts"]}
        self.assertEqual(got, {"u1": hit, "u2": None})     # u3 belongs to another tenant and is not listed at all

    def test_endpoint_inventory_is_tenant_scoped(self):
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM commands"); c.execute("DELETE FROM endpoints")
            for t, e in (("acme", "pc-1"), ("other", "pc-2")):
                c.execute("INSERT INTO endpoints (tenant_id, endpoint_id, hostname, platform) VALUES (%s, %s, 'h', 'linux')", (t, e))
        self.assertEqual([e["endpoint_id"] for e in self.get("/api/v2/endpoints", "ten").json()["endpoints"]], ["pc-1"])
        self.assertEqual(self.get("/api/v2/endpoints").status_code, 403)
        self.assertEqual(self.c.get("/api/v2/endpoints").status_code, 401)

    def test_access_model_has_no_bypass(self):
        SESS["viewer"] = {"username": "v", "user_id": "u-v", "tenant_id": "acme", "permissions": ["alerts:read"]}
        SESS["legacy"] = {"username": "admin", "customer_id": "_all_"}                  # a session from the old login
        SESS["op2"] = {"username": "root", "user_id": "u-op2", "tenant_id": None, "permissions": []}
        data = ("/api/v2/alerts", "/api/v2/endpoints", "/api/v2/compliance/overview", "/api/v2/incidents/x/alerts",
                "/api/v2/stream", "/api/v2/events/1", "/api/v2/investigation/graph?alert_id=1", "/api/v2/investigation/timeline?alert_id=1",
                "/api/v2/endpoints/vm-a/profile", "/api/v2/healing/overview", "/api/v2/fl/overview")
        for who in ("legacy", "op2"):
            for p in data:
                self.assertEqual(self.get(p, who).status_code, 403, (who, p))
        for p in ("/api/v2/endpoints", "/api/v2/compliance/overview", "/api/v2/incidents/x/alerts", "/api/v2/healing/overview"):
            self.assertEqual(self.get(p, "viewer").status_code, 403, ("viewer lacks the permission", p))
        self.assertEqual(self.get("/api/v2/alerts", "viewer").status_code, 200)
        self.assertEqual(self.get("/api/v2/me", "legacy").json()["role"], "tenant")      # never shown as operator

    def test_healing_is_tenant_scoped(self):
        with ghostit_db.pool().connection() as c:
            c.execute("DELETE FROM gcrf_recoveries")
            for t, s in (("acme", "committed"), ("other", "awaiting_approval")):
                c.execute("INSERT INTO gcrf_recoveries (tenant_id, resource, state) VALUES (%s, 'svc', %s)", (t, s))
        mine = self.get("/api/v2/healing/overview", "ten").json()
        self.assertEqual([r["tenant_id"] for r in mine["recoveries"]], ["acme"])
        self.assertEqual(mine["awaiting_approval"], [])
        allr = self.get("/api/v2/healing/overview").json()
        self.assertEqual(len(allr["recoveries"]), 2)
        self.assertEqual(len(allr["awaiting_approval"]), 1)


if __name__ == "__main__":
    unittest.main()
