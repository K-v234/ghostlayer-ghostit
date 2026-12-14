"""History-aware decisions: annotation of proposals and the bounded withholding of automatic proposals for repeatedly refuted techniques.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_history -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from gcrf import history as H                                            # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import outcomes as O                                           # noqa: E402
from gcrf.test_endpoint import T, E, setUpModule, tearDownModule         # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


class Hist(Desk):
    def label(self, verdict, technique="T1486"):
        pid, _ = D.propose(T, E, "bob", "earlier case", "operator", evidence={"technique": technique})
        D.deny(pid, "alice", "closed")
        with G.connect() as c:
            oid = c.execute("SELECT outcome_id FROM response_outcomes WHERE proposal_id = %s", (pid,)).fetchone()["outcome_id"]
            O.set_verdict(c, str(oid), "dana", verdict)

    def advice(self, technique="T1486"):
        with G.connect() as c:
            return H.advise(c, T, E, technique)

    def withheld(self):
        with G.connect() as c:
            return c.execute("SELECT count(*) AS n FROM command_audit WHERE event = 'isolation_withheld_by_history'").fetchone()["n"]


class Advice(Hist):
    def test_no_history_is_normal_and_silent(self):
        a = self.advice()
        self.assertEqual((a["advice"], a["cases"], a["note"]), ("normal", 0, ""))
        self.put_incident()
        D.propose_from_incidents()
        self.assertNotIn("history:", self.proposals()[0]["reason"])
        with G.connect() as c:
            self.assertNotIn("history:", O.listing(c)[0]["why"])

    def test_five_false_positives_and_no_confirmation_is_noisy(self):
        for _ in range(5):
            self.label("false_positive")
        a = self.advice()
        self.assertEqual((a["advice"], a["false_positive"], a["true_positive"]), ("noisy", 5, 0))
        self.assertIn("all labelled false positives", a["note"])

    def test_four_is_not_enough_and_one_confirmation_ends_noisy(self):
        for _ in range(4):
            self.label("false_positive")
        self.assertEqual(self.advice()["advice"], "normal")
        self.label("false_positive")
        self.assertEqual(self.advice()["advice"], "noisy")
        self.label("true_positive")
        self.assertEqual(self.advice()["advice"], "normal")

    def test_confirmed_attacks_make_it_proven(self):
        for _ in range(3):
            self.label("true_positive")
        self.label("false_positive")
        a = self.advice()
        self.assertEqual(a["advice"], "proven")
        self.assertIn("3 of 4", a["note"])

    def test_other_techniques_and_unknown_verdicts_do_not_count(self):
        for _ in range(6):
            self.label("false_positive", "T1059")
        for _ in range(6):
            self.label("unknown")
        self.assertEqual(self.advice()["advice"], "normal")


class Decisions(Hist):
    def test_a_noisy_technique_is_withheld_audited_once_and_still_proposable_by_hand(self):
        for _ in range(5):
            self.label("false_positive")
        self.put_incident()
        self.assertEqual(D.propose_from_incidents(), 0)
        self.assertEqual(D.propose_from_incidents(), 0)
        self.assertEqual(len([p for p in self.proposals() if p["source"] == "incident"]), 0)
        self.assertEqual(self.withheld(), 1)
        pid, created = D.propose(T, E, "bob", "operator insists", "operator", incident_id="inc-1")
        self.assertTrue(created)

    def test_four_false_positives_still_propose_and_show_the_approver_the_history(self):
        for _ in range(4):
            self.label("false_positive")
        self.put_incident()
        self.assertEqual(D.propose_from_incidents(), 1)
        with G.connect() as c:
            case = [x for x in O.listing(c) if x["trigger"] == "incident"][0]
        self.assertEqual(case["features"]["history"]["false_positive"], 4)
        self.assertIn("history: earlier labelled cases", case["why"])

    def test_suppression_can_be_switched_off(self):
        for _ in range(5):
            self.label("false_positive")
        self.put_incident()
        with mock.patch.dict(os.environ, {"GCRF_HISTORY_SUPPRESS": "off"}):
            self.assertEqual(D.propose_from_incidents(), 1)
        self.assertEqual(self.withheld(), 0)

    def test_a_proven_technique_is_annotated_not_rushed(self):
        for _ in range(2):
            self.label("true_positive")
        self.put_incident()
        D.propose_from_incidents()
        p = [x for x in self.proposals() if x["source"] == "incident"][0]
        self.assertEqual(p["status"], "pending")
        self.assertEqual(p["evidence"]["history"]["advice"], "proven")

    def test_the_engines_and_operators_proposals_are_never_withheld(self):
        for _ in range(5):
            self.label("false_positive")
        pid, created = D.propose(T, E, "gcrf-engine", "compromise", "engine", evidence={"technique": "T1486"})
        self.assertTrue(created)

    def test_a_recent_isolation_of_the_endpoint_is_noted(self):
        self.run_prior_isolation()
        a = self.advice()
        self.assertEqual(a["endpoint_isolations_30d"], 1)
        self.assertIn("isolated 1 time(s)", a["note"])

    def test_a_broken_history_never_blocks_a_proposal(self):
        self.put_incident()
        with mock.patch.object(H, "advise", side_effect=RuntimeError("boom")):
            self.assertEqual(D.propose_from_incidents(), 1)
            D.deny(str(self.proposals()[0]["proposal_id"]), "alice")
            pid, created = D.propose(T, E, "bob", "r", "operator")
        self.assertTrue(created)

    def run_prior_isolation(self):
        self.iso_agent()
        pid, _ = D.propose(T, E, "bob", "r", "operator")
        D.approve(pid, "alice")
        D.execute_approved(self.adapters(), simulate=False)


if __name__ == "__main__":
    unittest.main()
