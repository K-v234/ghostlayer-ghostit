"""The isolation routes of the dashboard API: permissions, tenant scoping and the desk's own rules, through the real FastAPI app.
Needs fastapi + httpx (skipped without them) and a *_test database.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=.:db:dashboard/api:playbooks python -m unittest gcrf.test_isolation_routes -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db"), os.path.join(ROOT, "dashboard", "api"), os.path.join(ROOT, "playbooks")):
    if p not in sys.path:
        sys.path.insert(0, p)

try:
    from fastapi.testclient import TestClient
    import server
    HAVE = True
except Exception as _e:   # missing fastapi / httpx / server dependencies
    HAVE, WHY = False, str(_e)

import ghostit_db as G                                                   # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf.test_endpoint import T, E, setUpModule, tearDownModule         # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402

PERMS = ["incidents:read", "incidents:update", "approvals:decide"]


def sess(user="alice", tenant=T, perms=PERMS):
    return {"username": user, "user_id": "u-" + user, "tenant_id": tenant, "permissions": list(perms)}


@unittest.skipUnless(HAVE, "fastapi/httpx/server not importable here")
class Routes(Desk):
    def as_(self, s):
        server.app.dependency_overrides[server._verify_session] = lambda: s
        return TestClient(server.app)

    def tearDown(self):
        server.app.dependency_overrides.clear()
        super().tearDown()

    def status(self, pid):
        with G.connect() as c:
            return c.execute("SELECT status FROM isolation_proposals WHERE proposal_id = %s", (pid,)).fetchone()["status"]

    def proposal(self):
        self.put_incident()
        D.propose_from_incidents()
        return str(self.proposals()[0]["proposal_id"])

    def test_listing_is_tenant_scoped_and_needs_read_permission(self):
        self.proposal()
        r = self.as_(sess()).get("/api/isolation/proposals")
        self.assertEqual((r.status_code, r.json()["total"]), (200, 1))
        self.assertEqual(self.as_(sess("eve", "other")).get("/api/isolation/proposals").json()["total"], 0)
        self.assertEqual(self.as_(sess("op", None)).get("/api/isolation/proposals").status_code, 403)
        self.assertEqual(self.as_(sess("v", T, [])).get("/api/isolation/proposals").status_code, 403)

    def test_approval_needs_the_permission_and_the_right_tenant(self):
        pid = self.proposal()
        self.assertEqual(self.as_(sess("v", T, ["incidents:read"])).post("/api/isolation/proposals/%s/approve" % pid, json={}).status_code, 403)
        self.assertEqual(self.as_(sess("eve", "other")).post("/api/isolation/proposals/%s/approve" % pid, json={}).status_code, 404)
        self.assertEqual(self.as_(sess()).post("/api/isolation/proposals/not-an-id/approve", json={}).status_code, 404)
        self.assertEqual(self.status(pid), "pending")

    def test_a_named_human_approves_and_the_desk_rules_still_apply(self):
        pid = self.proposal()
        r = self.as_(sess("alice")).post("/api/isolation/proposals/%s/approve" % pid, json={"note": "owner confirmed"})
        self.assertEqual((r.status_code, r.json()["status"], r.json()["by"]), (200, "approved", "alice"))
        self.assertEqual(self.status(pid), "approved")
        self.assertEqual(self.as_(sess("alice")).post("/api/isolation/proposals/%s/approve" % pid, json={}).status_code, 409)   # not pending any more

    def test_the_requester_cannot_approve_their_own_proposal_through_the_api(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        r = self.as_(sess("bob")).post("/api/isolation/proposals/%s/approve" % pid, json={})
        self.assertEqual(r.status_code, 409)
        self.assertIn("requester", r.json()["detail"])
        self.assertEqual(self.status(pid), "pending")

    def test_deny_then_verdict(self):
        pid = self.proposal()
        c = self.as_(sess("alice"))
        self.assertEqual(c.post("/api/isolation/proposals/%s/deny" % pid, json={"note": "test box"}).json()["status"], "denied")
        oid = c.get("/api/isolation/proposals").json()["proposals"][0]["case"]["outcome_id"]
        self.assertEqual(c.post("/api/isolation/outcomes/%s/verdict" % oid, json={"verdict": "maybe"}).status_code, 409)
        self.assertEqual(self.as_(sess("eve", "other")).post("/api/isolation/outcomes/%s/verdict" % oid, json={"verdict": "false_positive"}).status_code, 404)
        self.assertEqual(self.as_(sess("v", T, ["incidents:read"])).post("/api/isolation/outcomes/%s/verdict" % oid, json={"verdict": "false_positive"}).status_code, 403)
        c = self.as_(sess("alice"))   # the app has one session override at a time: switch back after the other callers
        r = c.post("/api/isolation/outcomes/%s/verdict" % oid, json={"verdict": "false_positive", "note": "test machine"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["by"], "alice")
        case = c.get("/api/isolation/proposals").json()["proposals"][0]["case"]
        self.assertEqual((case["verdict"], case["verdict_by"]), ("false_positive", "alice"))

    def test_a_verdict_on_an_open_case_is_refused(self):
        pid = self.proposal()
        c = self.as_(sess("alice"))
        oid = c.get("/api/isolation/proposals").json()["proposals"][0]["case"]["outcome_id"]
        self.assertEqual(c.post("/api/isolation/outcomes/%s/verdict" % oid, json={"verdict": "true_positive"}).status_code, 409)

    def test_an_over_long_note_is_rejected_by_validation(self):
        pid = self.proposal()
        self.assertEqual(self.as_(sess()).post("/api/isolation/proposals/%s/approve" % pid, json={"note": "x" * 501}).status_code, 422)


if __name__ == "__main__":
    unittest.main()
