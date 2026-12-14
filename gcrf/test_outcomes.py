"""Outcome memory: the case row follows the proposal through decision, execution, release and the human verdict.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_outcomes -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import outcomes as O                                           # noqa: E402
from gcrf import store                                                   # noqa: E402
from gcrf.test_endpoint import T, E, RES, setUpModule, tearDownModule    # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


class Memory(Desk):
    def cases(self):
        with G.connect() as c:
            return O.listing(c, 50)

    def case(self):
        cs = self.cases()
        self.assertEqual(len(cs), 1)
        return cs[0]

    def run_incident_to_isolation(self, release=False):
        ag = self.iso_agent()
        self.put_incident()
        D.propose_from_incidents()
        pid = str(self.proposals()[0]["proposal_id"])
        D.approve(pid, "alice", "confirmed with the owner")
        D.execute_approved(self.adapters(), simulate=False)
        if release:
            store.release_lease(RES, "t1", 0)
            self.adapter().release_isolation()
        return ag, pid


class Lifecycle(Memory):
    def test_a_proposal_opens_a_case_with_what_the_system_saw(self):
        self.put_incident()
        D.propose_from_incidents()
        c = self.case()
        self.assertEqual((c["outcome"], c["trigger"], c["incident_id"], c["decision"]), ("pending", "incident", "inc-1", None))
        self.assertEqual((c["features"]["technique"], c["features"]["severity"], c["features"]["alert_count"], c["features"]["sources"]),
                         ("T1486", "critical", 3, ["ransomware"]))
        self.assertIn("incident inc-1", c["why"])
        self.assertIn("T1486", c["why"])
        self.assertIn("waiting for a decision", c["why"].lower())

    def test_approval_is_recorded_with_the_approver_and_the_note_in_the_why(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice", "owner confirmed")
        c = self.case()
        self.assertEqual((c["decision"], c["decided_by"], c["outcome"]), ("isolate", "alice", "pending"))
        self.assertIn("approved by alice", c["why"])
        self.assertIn("owner confirmed", c["why"])
        self.assertIn("not yet executed", c["why"])

    def test_denial_closes_the_case_as_denied(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.deny(pid, "alice", "false alarm")
        c = self.case()
        self.assertEqual((c["decision"], c["outcome"]), ("deny", "denied"))
        self.assertIn("denied by alice", c["why"])
        self.assertIn("nothing was isolated", c["why"].lower())

    def test_expiry_and_a_closed_incident_close_their_cases(self):
        D.propose(T, E, "bob", "r", "operator", ttl_s=1)
        time.sleep(1.2)
        D.expire()
        self.assertEqual(self.case()["outcome"], "expired")

    def test_a_closed_incident_cancels_the_case(self):
        self.put_incident()
        D.propose_from_incidents()
        with G.connect() as c:
            c.execute("UPDATE incidents SET closed = true")
        D.expire()
        c = self.case()
        self.assertEqual(c["outcome"], "cancelled")
        self.assertIn("incident was closed", c["why"])

    def test_expiry_found_while_approving_also_closes_the_case(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator", ttl_s=1)
        time.sleep(1.2)
        with self.assertRaises(D.DeskError):
            D.approve(pid, "alice")
        self.assertEqual(self.case()["outcome"], "expired")


class Execution(Memory):
    def test_an_isolation_records_the_commands_the_witnesses_and_the_token(self):
        ag, pid = self.run_incident_to_isolation()
        c = self.case()
        self.assertEqual((c["outcome"], c["decision"], c["decided_by"]), ("isolated", "isolate", "alice"))
        self.assertEqual(c["fencing_token"], ag.params[0]["fencing_token"])
        self.assertEqual([x["kind"] for x in c["command_ids"]], ["isolate_network", "report_status"])
        self.assertTrue(all(x["status"] == "done" for x in c["command_ids"]))
        self.assertEqual([w["name"] for w in c["verification"]["witnesses"]], ["isolation_command_result", "isolation_live_state"])
        self.assertEqual(c["verification"]["rule_hash"], "h" * 64)
        self.assertIsNotNone(c["isolated_at"])
        self.assertEqual(c["recovery_id"], str(self.proposals()[0]["recovery_id"]))
        for part in ("approved by alice", "isolated (fencing token", "isolation_live_state"):
            self.assertIn(part, c["why"].lower() if part.startswith("isolated") else c["why"])

    def test_a_failed_isolation_keeps_the_error(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice")
        D.execute_approved(self.adapters(self.adapter(wait_s=1)), simulate=False)
        c = self.case()
        self.assertEqual(c["outcome"], "failed")
        self.assertIn("ChannelError", c["verification"]["error"])
        self.assertIn("isolation failed", c["why"].lower())
        self.assertIsNone(c["isolated_at"])

    def test_simulation_is_recorded_as_such(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice")
        D.execute_approved(self.adapters(), simulate=True)
        c = self.case()
        self.assertEqual(c["outcome"], "simulated")
        self.assertIn("nothing was sent", c["why"])

    def test_a_case_from_the_engine_keeps_the_diagnosis(self):
        self.iso_agent()
        self.tel.canary_hits = lambda tenant, window: 2
        self.engine().run(T, RES, self.adapter())
        c = self.case()
        self.assertEqual((c["trigger"], c["features"]["diagnosis"]), ("engine", "compromise"))
        self.assertIn("canary_hit_recent", c["features"]["signals"])
        self.assertIn("GCRF diagnosed compromise", c["why"])


class Release(Memory):
    def test_release_closes_the_case_with_who_and_when(self):
        self.run_incident_to_isolation()
        self.adapter().release_isolation(holder="carol")
        c = self.case()
        self.assertEqual((c["outcome"], c["released_by"]), ("released", "carol"))
        self.assertIsNotNone(c["released_at"])
        self.assertIn("then released by carol", c["why"])

    def test_a_release_the_agent_does_not_confirm_reopens_the_case(self):
        ag, _ = self.run_incident_to_isolation()
        orig = ag.result
        state = {"n": 0}

        def liar(env):
            out = orig(env)
            if env["action_class"] == "report_status":
                out[1]["isolation"] = {"active": True}      # still isolated after the release
            return out
        ag.result = liar
        with self.assertRaises(Exception):
            self.adapter().release_isolation(holder="carol")
        self.assertEqual(self.case()["outcome"], "isolated")


class Verdict(Memory):
    def test_a_verdict_needs_a_closed_case_a_name_and_a_valid_label(self):
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        oid = str(self.case()["outcome_id"])
        with G.connect() as c:
            with self.assertRaises(O.OutcomeError):
                O.set_verdict(c, oid, "dana", "true_positive")            # still pending
        D.deny(pid, "alice", "no")
        with G.connect() as c:
            with self.assertRaises(O.OutcomeError):
                O.set_verdict(c, oid, "", "true_positive")
            with self.assertRaises(O.OutcomeError):
                O.set_verdict(c, oid, "dana", "maybe")
            with self.assertRaises(O.OutcomeError):
                O.set_verdict(c, "nope", "dana", "unknown")
            O.set_verdict(c, oid, "dana", "false_positive", "backup job")
        c = self.case()
        self.assertEqual((c["verdict"], c["verdict_by"], c["verdict_note"]), ("false_positive", "dana", "backup job"))
        self.assertIn("Verdict: false_positive by dana", c["why"])

    def test_a_verdict_is_audited(self):
        self.run_incident_to_isolation()
        oid = str(self.case()["outcome_id"])
        with G.connect() as c:
            O.set_verdict(c, oid, "dana", "true_positive")
        self.assertIn("isolation_verdict", [e for e, _ in self.audit_events()])


class Integrity(Memory):
    def test_one_case_per_proposal(self):
        self.put_incident()
        D.propose_from_incidents()
        D.propose_from_incidents()
        self.assertEqual(len(self.cases()), 1)

    def test_the_migration_backfills_existing_proposals(self):
        pid, _ = D.propose(T, E, "bob", "suspected", "operator")
        D.approve(pid, "alice", "ok")
        with G.connect() as c:
            c.execute("UPDATE isolation_proposals SET status = 'executed', finished_at = now() WHERE proposal_id = %s", (pid,))
            c.execute("DELETE FROM response_outcomes")
            sql = open(os.path.join(ROOT, "db", "migrations", "0015_response_outcomes.sql")).read()
            c.execute(sql[sql.index("INSERT INTO response_outcomes"):])
        x = self.case()
        self.assertEqual((x["outcome"], x["decision"], x["decided_by"], x["trigger"]), ("isolated", "isolate", "alice", "operator"))
        self.assertIn("recorded from the proposal", x["why"])


if __name__ == "__main__":
    unittest.main()
