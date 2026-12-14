"""Dashboard read side for isolation proposals: tenant scoping, the joined case, and ownership checks.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db:dashboard/api python -m unittest gcrf.test_isolation_review -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db"), os.path.join(ROOT, "dashboard", "api")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
import isolation_review as R                                             # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import outcomes as O                                           # noqa: E402
from gcrf.test_endpoint import T, E, setUpModule, tearDownModule         # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


class Review(Desk):
    def listing(self, tenant=T, **kw):
        with G.connect() as c:
            return R.list_cases(c, tenant, **kw)

    def test_a_proposal_comes_with_its_case_and_is_json_safe(self):
        self.put_incident()
        D.propose_from_incidents()
        out = self.listing()
        json.dumps(out)
        p = out["proposals"][0]
        self.assertEqual((out["total"], p["status"], p["incident_id"], p["source"]), (1, "pending", "inc-1", "incident"))
        self.assertEqual(p["case"]["outcome"], "pending")
        self.assertIn("incident inc-1", p["case"]["why"])

    def test_the_decision_and_the_verdict_show_up(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice", "ok")
        p = self.listing()["proposals"][0]
        self.assertEqual((p["status"], p["decided_by"], p["decision_note"]), ("approved", "alice", "ok"))

    def test_another_tenant_sees_nothing_and_cannot_claim_ownership(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        self.assertEqual(self.listing("other")["total"], 0)
        with G.connect() as c:
            oid = c.execute("SELECT outcome_id FROM response_outcomes").fetchone()["outcome_id"]
            self.assertTrue(R.proposal_in_tenant(c, T, pid))
            self.assertFalse(R.proposal_in_tenant(c, "other", pid))
            self.assertTrue(R.outcome_in_tenant(c, T, str(oid)))
            self.assertFalse(R.outcome_in_tenant(c, "other", str(oid)))

    def test_junk_ids_are_not_owned_and_do_not_raise(self):
        with G.connect() as c:
            for bad in ("", "nope", "1; DROP TABLE x", None):
                self.assertFalse(R.proposal_in_tenant(c, T, bad))
                self.assertFalse(R.outcome_in_tenant(c, T, bad))

    def test_status_filter_and_limit(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.deny(pid, "alice", "no")
        self.assertEqual(self.listing(status="denied")["total"], 1)
        self.assertEqual(self.listing(status="pending")["total"], 0)
        self.assertEqual(self.listing(limit=0)["total"], 1)
        self.assertEqual(self.listing(limit=99999)["total"], 1)

    def test_a_verdict_is_visible_after_it_is_recorded(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.deny(pid, "alice", "false alarm")
        with G.connect() as c:
            oid = str(O.listing(c, 5)[0]["outcome_id"])
            O.set_verdict(c, oid, "alice", "false_positive", "test machine")
        case = self.listing()["proposals"][0]["case"]
        self.assertEqual((case["verdict"], case["verdict_by"], case["verdict_note"]), ("false_positive", "alice", "test machine"))


if __name__ == "__main__":
    unittest.main()
