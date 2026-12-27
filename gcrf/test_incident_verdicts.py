"""Incident verdicts against a real database.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_incident_verdicts -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from gcrf import incident_verdicts as IV                                 # noqa: E402
from gcrf import explain                                                 # noqa: E402
from gcrf.test_endpoint import T, setUpModule, tearDownModule            # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


def put_alert(c, aid, iid, rule, tenant=T):
    c.execute("INSERT INTO alerts (alert_id, tenant_id, source, severity, ts, comm, pid, reason, incident_id) "
              "VALUES (%s, %s, 'detection', 'high', now(), %s, 1, 'r', %s)", (aid, tenant, "detection:" + rule, iid))


class Verdicts(Desk):
    def test_verdict_is_stored_with_the_rules_behind_the_incident_and_can_be_replaced(self):
        self.put_incident()
        with G.connect() as c:
            put_alert(c, "a1", "inc-1", "C14_X"); put_alert(c, "a2", "inc-1", "C14_X")
            IV.set_verdict(c, T, "inc-1", "alice", "false_positive", "my own shell")
            r = IV.get(c, T, "inc-1")
            self.assertEqual((r["verdict"], r["verdict_by"]), ("false_positive", "alice"))
            IV.set_verdict(c, T, "inc-1", "bob", "true_positive")
            self.assertEqual(IV.get(c, T, "inc-1")["verdict_by"], "bob")
            rows = IV.learning_rows(c)
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["features"]["rule"], rows[0]["verdict"]), ("C14_X", "true_positive"))
            n = c.execute("SELECT count(*) n FROM command_audit WHERE event = 'incident_verdict'").fetchone()["n"]
            self.assertEqual(n, 2)

    def test_benign_verdict_confirmation_two_person_rule(self):
        self.put_incident()
        with G.connect() as c:
            IV.set_verdict(c, T, "inc-1", "alice", "false_positive", "my own shell")
            with self.assertRaises(IV.VerdictError):
                IV.confirm(c, T, "inc-1", "alice")                   # nobody confirms their own verdict
            with self.assertRaises(IV.VerdictError):
                IV.confirm(c, T, "inc-1", "")
            with self.assertRaises(IV.VerdictError):
                IV.confirm(c, "other", "inc-1", "bob")               # another tenant sees "no such incident verdict"
            IV.confirm(c, T, "inc-1", "bob", "looked at it too")
            from gcrf import gie_feedback as GF
            rows = GF.rows(c, T)
            self.assertEqual(rows[0]["confirmed_by"], ["bob"])
            self.assertEqual(GF.report(c, T)["unconfirmed_benign"], 0)       # confirmed, so it is not counted as unconfirmed
            n = c.execute("SELECT count(*) n FROM command_audit WHERE event = 'incident_verdict_confirmed'").fetchone()["n"]
            self.assertEqual(n, 1)
            IV.set_verdict(c, T, "inc-1", "carol", "false_positive", "re-judged")       # a new verdict clears the old confirmation
            self.assertEqual(GF.rows(c, T)[0]["confirmed_by"], [])

    def test_only_benign_verdicts_are_confirmed(self):
        self.put_incident()
        with G.connect() as c:
            IV.set_verdict(c, T, "inc-1", "alice", "true_positive")
            with self.assertRaises(IV.VerdictError):
                IV.confirm(c, T, "inc-1", "bob")

    def test_refusals(self):
        self.put_incident()
        with G.connect() as c:
            for who, v, tenant, iid in (("", "false_positive", T, "inc-1"), ("alice", "maybe", T, "inc-1"), ("alice", "false_positive", "other", "inc-1"),
                                        ("alice", "false_positive", T, "nope")):
                with self.assertRaises(IV.VerdictError):
                    IV.set_verdict(c, tenant, iid, who, v)

    def test_the_story_shows_the_verdict_and_an_isolated_incident_counts_once(self):
        self.put_incident()
        with G.connect() as c:
            self.assertIsNone(explain.explain(c, T, "inc-1")["incident_verdict"])
            IV.set_verdict(c, T, "inc-1", "alice", "false_positive")
            self.assertEqual(explain.explain(c, T, "inc-1")["incident_verdict"]["verdict_by"], "alice")
