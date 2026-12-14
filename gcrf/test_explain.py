"""Explain: the incident story comes only from recorded facts, is tenant-scoped and lists what is missing.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_explain -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import json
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
from gcrf import explain as X                                            # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import outcomes as O                                           # noqa: E402
from gcrf import store                                                   # noqa: E402
from gcrf.test_endpoint import T, E, RES, setUpModule, tearDownModule    # noqa: E402,F401
from gcrf.test_isolation_desk import Desk, incident  # noqa: E402


class Story(Desk):
    def alert(self, i, reason, source="ransomware", incident="inc-1", tenant=T):
        with G.connect() as c:
            stores.upsert_alert(c, {"alert_id": "a%s" % i, "incident_id": incident, "tenant_id": tenant, "source": source, "severity": "critical",
                                    "ts": datetime.now(timezone.utc).isoformat(), "pid": 4, "host": "h", "comm": "enc.exe", "reason": reason})

    def ex(self, iid="inc-1", tenant=T):
        with G.connect() as c:
            return X.explain(c, tenant, iid)

    def test_an_unknown_or_other_tenants_incident_gives_the_same_refusal(self):
        self.put_incident()
        for iid, t in (("nope", T), ("inc-1", "other-tenant"), ("inc-1", "")):
            with self.assertRaises(X.ExplainError):
                self.ex(iid, t)

    def test_an_incident_without_alerts_or_a_case_says_what_is_missing(self):
        self.put_incident(sev="high")
        e = self.ex()
        self.assertIn("high incident on h", e["narrative"][0])
        self.assertIn("Encrypted for Impact (T1486)", e["narrative"][0])
        self.assertIn("90%", e["narrative"][0])
        text = " ".join(e["narrative"])
        self.assertIn("only made for critical incidents", text)
        self.assertTrue(any("no alert rows" in g for g in e["gaps"]))
        self.assertIsNone(e["response"])

    def test_alert_reasons_appear_once_and_in_order(self):
        self.put_incident()
        self.alert(1, "mass file rename"); self.alert(2, "mass file rename"); self.alert(3, "ransom note written")
        e = self.ex()
        line = [p for p in e["narrative"] if p.startswith("What the alerts say")][0]
        self.assertEqual(line, "What the alerts say: mass file rename; ransom note written.")
        self.assertEqual(len(e["alerts"]), 3)

    def test_a_pending_proposal_is_reported_as_waiting_for_a_human(self):
        self.put_incident()
        D.propose_from_incidents()
        e = self.ex()
        self.assertEqual(e["response"]["outcome"], "pending")
        self.assertTrue(any("waiting for a named human" in g for g in e["gaps"]))
        self.assertIn("isolation proposed", " ".join(t["what"] for t in e["timeline"]))

    def test_the_whole_story_from_alert_to_verdict(self):
        ag = self.iso_agent()
        self.put_incident()
        self.alert(1, "mass file rename")
        D.propose_from_incidents()
        pid = str(self.proposals()[0]["proposal_id"])
        D.approve(pid, "alice", "owner confirmed")
        D.execute_approved(self.adapters(), simulate=False)
        store.release_lease(RES, "t1", 0)
        self.adapter().release_isolation()
        with G.connect() as c:
            oid = str(O.listing(c, 5)[0]["outcome_id"])
            O.set_verdict(c, oid, "alice", "true_positive", "it was real")
        e = self.ex()
        r = e["response"]
        self.assertEqual((r["decision"], r["decided_by"], r["verdict"], r["verdict_by"]), ("isolate", "alice", "true_positive", "alice"))
        text = "\n".join(X.render(e).splitlines())
        for needle in ("Encrypted for Impact", "mass file rename", "approved by alice", "Verdict: true_positive by alice"):
            self.assertIn(needle, text)
        whats = [t["what"] for t in e["timeline"]]
        self.assertTrue(any(w.startswith("approved by alice") for w in whats))
        self.assertTrue(any("verdict true_positive by alice" in w for w in whats))
        self.assertEqual([t["at"] for t in e["timeline"]], sorted(t["at"] for t in e["timeline"]))
        self.assertEqual(e["gaps"], [])

    def test_an_isolated_case_without_a_verdict_lists_the_gap(self):
        self.iso_agent()
        self.put_incident()
        D.propose_from_incidents()
        pid = str(self.proposals()[0]["proposal_id"])
        D.approve(pid, "alice")
        D.execute_approved(self.adapters(), simulate=False)
        self.assertTrue(any("no human verdict" in g for g in self.ex()["gaps"]))

    def test_the_result_is_json_safe_and_other_tenants_cases_do_not_leak(self):
        self.put_incident()
        D.propose_from_incidents()
        json.dumps(self.ex())
        with G.connect() as c:
            stores.upsert_incident(c, incident("inc-1x", tenant="other"))
        with G.connect() as c:
            e = X.explain(c, "other", "inc-1x")
        self.assertIsNone(e["response"])
        self.assertNotIn("inc-1 ", " ".join(e["narrative"]))


if __name__ == "__main__":
    unittest.main()
