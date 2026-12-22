"""Isolation desk: proposals from incidents / the engine / an operator, approval rules, execution through the real command store.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_isolation_desk -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
import stores                                                            # noqa: E402
from control import commands                                             # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf.executor import ChannelError                                   # noqa: E402
from gcrf.test_endpoint import T, E, RES, setUpModule, tearDownModule    # noqa: E402,F401
from gcrf.test_endpoint_isolation import Iso                             # noqa: E402


def incident(iid="inc-1", sev="critical", host="h", closed=False, tenant=T):
    now = datetime.now(timezone.utc).isoformat()
    return {"incident_id": iid, "tenant_id": tenant, "created_at": now, "updated_at": now, "host": host, "severity": sev, "confidence": 0.9,
            "window_type": "rapid", "tactic_id": "TA0040", "tactic_name": "Impact", "technique_id": "T1486", "technique_name": "Encrypted for Impact",
            "alert_count": 3, "alert_ids": ["a1"], "sources": ["ransomware"], "summary": "mass encryption", "closed": closed}


class Desk(Iso):
    def put_incident(self, **kw):
        with G.connect() as c:
            stores.upsert_incident(c, incident(**kw))

    def proposals(self):
        return D.listing(50)

    def adapters(self, ad=None):
        return {RES: (T, ad or self.adapter())}


class Proposals(Desk):
    def test_a_critical_incident_on_a_known_host_becomes_a_pending_proposal_and_nothing_is_sent(self):
        ag = self.iso_agent()
        self.put_incident()
        self.assertEqual(D.propose_from_incidents(), 1)
        p, = self.proposals()
        self.assertEqual((p["status"], p["source"], p["incident_id"], p["requested_by"], p["endpoint_id"]), ("pending", "incident", "inc-1", "gcrf-incident-bridge", E))
        self.assertEqual((p["evidence"]["technique"], p["evidence"]["alert_count"]), ("T1486", 3))
        self.assertEqual(ag.seen, [])
        D.execute_approved(self.adapters(), simulate=False)          # nothing approved: nothing happens
        self.assertEqual((ag.seen, self.status()), ([], "active"))

    def test_the_case_records_which_detection_rules_caused_it(self):
        self.iso_agent()
        self.put_incident()
        now = datetime.now(timezone.utc).isoformat()
        with G.connect() as c:
            for i, rule in enumerate(("C10_IDENTITY", "C10_IDENTITY", "detection:C14_X")):
                stores.upsert_alert(c, {"alert_id": "r%d" % i, "incident_id": "inc-1", "tenant_id": T, "source": "s", "severity": "high",
                                        "ts": now, "comm": rule if rule.startswith("detection:") else "detection:" + rule})
        self.assertEqual(D.propose_from_incidents(), 1)
        p, = self.proposals()
        self.assertEqual(p["evidence"]["rules"], ["C10_IDENTITY", "C14_X"])
        self.assertNotIn("rule", p["evidence"])            # two rules: no single rule is blamed

    def test_a_single_rule_incident_names_its_rule(self):
        self.iso_agent()
        self.put_incident()
        with G.connect() as c:
            stores.upsert_alert(c, {"alert_id": "r9", "incident_id": "inc-1", "tenant_id": T, "source": "s", "severity": "high",
                                    "ts": datetime.now(timezone.utc).isoformat(), "comm": "detection:C15_EVT_RANSOMWARE"})
        D.propose_from_incidents()
        p, = self.proposals()
        self.assertEqual(p["evidence"]["rule"], "C15_EVT_RANSOMWARE")

    def test_the_same_incident_is_proposed_once_even_after_a_denial(self):
        self.put_incident()
        D.propose_from_incidents()
        D.deny(str(self.proposals()[0]["proposal_id"]), "alice", "false positive")
        self.assertEqual(D.propose_from_incidents(), 0)
        self.assertEqual(len(self.proposals()), 1)

    def test_lower_severity_unknown_host_and_closed_incidents_are_not_proposed(self):
        self.put_incident(iid="a", sev="high")
        self.put_incident(iid="b", host="nobody")
        self.put_incident(iid="c", closed=True)
        self.assertEqual(D.propose_from_incidents(), 0)
        os.environ["GCRF_PROPOSE_SEVERITY"] = "high"
        try:
            self.assertEqual(D.propose_from_incidents(), 1)
        finally:
            del os.environ["GCRF_PROPOSE_SEVERITY"]

    def test_an_incident_whose_host_is_the_machine_id_finds_its_endpoint(self):
        # detections that carry the machine id (the incident bridge, the canary) name the endpoint id, not its OS hostname
        self.put_incident(host=E)
        self.assertEqual(D.propose_from_incidents(), 1)
        p, = self.proposals()
        self.assertEqual((p["tenant_id"], p["endpoint_id"]), (T, E))

    def test_a_machine_id_of_another_tenant_is_not_matched(self):
        with G.connect() as c:
            stores.upsert_endpoint(c, "tenant-2", "other-9", "other-host", "linux", "1.0")
        self.put_incident(host="other-9")
        self.assertEqual(D.propose_from_incidents(), 0)

    def test_a_host_that_maps_to_two_endpoints_is_not_guessed(self):
        with G.connect() as c:
            stores.upsert_endpoint(c, T, "second", "h", "linux", "1.0")
        self.put_incident()
        self.assertEqual(D.propose_from_incidents(), 0)

    def test_one_open_proposal_per_endpoint(self):
        a, created = D.propose(T, E, "bob", "r", "operator")
        b, created2 = D.propose(T, E, "carol", "r2", "operator")
        self.assertEqual((created, created2, a == b), (True, False, True))

    def test_a_closed_incident_cancels_its_pending_proposal(self):
        self.put_incident()
        D.propose_from_incidents()
        with G.connect() as c:
            c.execute("UPDATE incidents SET closed = true")
        self.assertEqual(D.expire(), 1)
        self.assertEqual(self.proposals()[0]["status"], "cancelled")

    def test_an_expired_proposal_cannot_be_approved(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator", ttl_s=1)
        import time
        time.sleep(1.2)
        with self.assertRaises(D.DeskError):
            D.approve(pid, "alice")
        self.assertEqual(self.proposals()[0]["status"], "expired")


class Approval(Desk):
    def test_the_requester_cannot_approve_their_own_proposal(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        with self.assertRaises(D.DeskError):
            D.approve(pid, "bob")
        self.assertEqual(self.proposals()[0]["status"], "pending")

    def test_approval_needs_a_name_and_a_policy_that_allows_isolation(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        with self.assertRaises(D.DeskError):
            D.approve(pid, "")
        with G.connect() as c:
            commands.set_policy(c, T, list(commands.DEFAULT_ALLOWED), "test")
        with self.assertRaises(D.DeskError) as cm:
            D.approve(pid, "alice")
        self.assertIn("policy", str(cm.exception))

    def test_a_decided_proposal_cannot_be_decided_again(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice", "ok")
        with self.assertRaises(D.DeskError):
            D.deny(pid, "carol")
        with self.assertRaises(D.DeskError):
            D.approve(pid, "carol")
        p = self.proposals()[0]
        self.assertEqual((p["status"], p["decided_by"], p["decision_note"]), ("approved", "alice", "ok"))

    def test_a_denied_proposal_never_isolates(self):
        ag = self.iso_agent()
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.deny(pid, "alice", "no")
        D.execute_approved(self.adapters(), simulate=False)
        self.assertEqual((ag.seen, self.status()), ([], "active"))

    def test_bad_ids_are_refused(self):
        with self.assertRaises(D.DeskError):
            D.approve("not-a-uuid", "alice")
        with self.assertRaises(D.DeskError):
            D.approve("00000000-0000-0000-0000-000000000000", "alice")


class Execution(Desk):
    def approved(self):
        pid, _ = D.propose(T, E, "bob", "suspected compromise", "operator")
        D.approve(pid, "alice", "confirmed with the owner")
        return pid

    def test_an_approved_proposal_is_executed_with_the_real_isolation_and_linked_to_its_recovery(self):
        ag = self.iso_agent()
        self.approved()
        self.assertEqual(D.execute_approved(self.adapters(), simulate=False), 1)
        p = self.proposals()[0]
        self.assertEqual((p["status"], p["result"]["isolated"]), ("executed", True))
        self.assertEqual((ag.seen, self.status()), (["isolate_network", "report_status"], "isolated"))
        rec = __import__("gcrf.store", fromlist=["x"]).get_recovery(p["recovery_id"])
        self.assertEqual(rec["state"], "isolated")
        self.assertEqual(rec["stages"][0]["detail"]["approved_by"], "alice")
        self.assertEqual(ag.params[0]["fencing_token"], p["result"]["fencing_token"])
        self.assertEqual(D.execute_approved(self.adapters(), simulate=False), 0)    # never executed twice

    def test_simulation_records_the_approval_and_sends_nothing(self):
        ag = self.iso_agent()
        self.approved()
        D.execute_approved(self.adapters(), simulate=True)
        self.assertEqual((self.proposals()[0]["status"], ag.seen, self.status()), ("simulated", [], "active"))

    def test_a_failed_isolation_is_recorded_and_escalated_not_called_done(self):
        self.approved()                                  # no agent running
        D.execute_approved(self.adapters(self.adapter(wait_s=1)), simulate=False)
        p = self.proposals()[0]
        self.assertEqual(p["status"], "failed")
        self.assertIn("ChannelError", p["result"]["error"])
        rec = __import__("gcrf.store", fromlist=["x"]).get_recovery(p["recovery_id"])
        self.assertEqual(rec["state"], "escalated")
        self.assertEqual(self.status(), "active")

    def test_an_endpoint_without_an_adapter_fails_cleanly(self):
        self.approved()
        D.execute_approved({}, simulate=False)
        self.assertEqual(self.proposals()[0]["status"], "failed")

    def test_a_busy_lease_leaves_the_proposal_approved_for_the_next_cycle(self):
        from gcrf import store
        store.acquire_lease(RES, "someone-else", 60)
        self.approved()
        self.assertEqual(D.execute_approved(self.adapters(), simulate=False), 0)
        self.assertEqual(self.proposals()[0]["status"], "approved")


class EngineRouting(Desk):
    def setUp(self):
        super().setUp()
        self.tel.canary_hits = lambda tenant, window: 2

    def test_a_compromise_diagnosis_proposes_isolation_and_waits_for_a_human(self):
        ag = self.iso_agent()
        res = self.engine().run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "awaiting_approval", res.reason)
        self.assertEqual((ag.seen, self.status()), ([], "active"))
        p, = self.proposals()
        self.assertEqual((p["status"], p["source"], p["requested_by"]), ("pending", "engine", "gcrf-engine"))
        self.assertEqual(p["evidence"]["diagnosis"]["classification"], "compromise")
        again = self.engine().run(T, RES, self.adapter())                      # next cycle: no second proposal
        self.assertEqual(again.outcome, "awaiting_approval")
        self.assertEqual(len(self.proposals()), 1)

    def test_after_approval_the_desk_isolates(self):
        ag = self.iso_agent()
        self.engine().run(T, RES, self.adapter())
        D.approve(str(self.proposals()[0]["proposal_id"]), "alice")
        D.execute_approved(self.adapters(), simulate=False)
        self.assertEqual((ag.seen, self.status()), (["isolate_network", "report_status"], "isolated"))

    def test_the_explicit_opt_out_keeps_the_old_automatic_path(self):
        ag = self.iso_agent()
        from gcrf.engine import Engine
        from gcrf.test_endpoint import CTRUST
        res = Engine(trust=CTRUST, simulate=False, holder="t1", isolation_approval=False).run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "isolated")
        self.assertEqual(ag.seen, ["isolate_network", "report_status"])

    def test_simulation_still_only_records(self):
        ag = self.iso_agent()
        res = self.engine(simulate=True).run(T, RES, self.adapter())
        self.assertEqual((res.outcome, ag.seen, self.proposals()), ("simulated", [], []))


if __name__ == "__main__":
    unittest.main()
