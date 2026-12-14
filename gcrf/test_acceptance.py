"""Ghost LIFE acceptance demonstration, stage 1 (roadmap section 3): the whole lifecycle in one ordered run.
Real code throughout: incident store, isolation desk (two-person approval, policy), GCRF endpoint adapter (signed commands with fencing tokens,
witnesses), outcome memory, history advice, explain, tenant scoping, the engine's collector recovery. The endpoint is a stand-in agent that
verifies the real command signatures and applies the real fencing rule (gcrf.test_endpoint_isolation.IsoAgent); the external probe is a stand-in
too. Steps that need the live pipeline or a real kernel (canary, endpoint report, gateway; real nftables; model promotion) are reported as
`not_run` with the reason, never as passed.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_acceptance -v
  GHOST_ACCEPTANCE_REPORT=/path/report.json  also writes the machine-readable result.
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import json
import os
import sys
import time
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
import stores                                                            # noqa: E402
from control import commands, signing                                    # noqa: E402
from gcrf import explain as X                                            # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import outcomes as O                                           # noqa: E402
from gcrf import store                                                   # noqa: E402
from gcrf.endpoint import EndpointAdapter                                # noqa: E402
from gcrf.executor import ActionFailed                                   # noqa: E402
from gcrf.test_endpoint import T, E, RES, AGENT_TRUST, setUpModule, tearDownModule   # noqa: E402,F401
from gcrf.test_endpoint_isolation import IsoAgent, FakeProbe             # noqa: E402
from gcrf.test_isolation_desk import Desk, incident                      # noqa: E402

T2, E2 = "tenant-2", "desk-9"
RES2 = "endpoint:%s/%s" % (T2, E2)

NOT_RUN = {
    1: ("trigger a test canary", "needs the live pipeline (canary service, agent): stage 2"),
    2: ("the endpoint reports the event", "needs the real agent: stage 2"),
    3: ("the event reaches the gateway and the detection engine", "needs the live gateway, broker and detection: stage 2"),
}
NAMES = {
    4: "the alert becomes a tenant-scoped incident",
    5: "the incident reaches the response workflow as a pending proposal (nothing is sent)",
    6: "operator approval: the requester cannot approve, a different named person can",
    7: "a signed isolation command with the fencing token is delivered and executed",
    8: "the endpoint applies the network rule (rule hash reported)",
    9: "an external probe confirms the prohibited path is blocked (stand-in probe)",
    10: "the command channel stays available while isolated, and a stale command is rejected",
    11: "independent verification: witnesses from at least two independent sources",
    12: "the incident, decision, action and verification are recorded as one linked case",
    13: "release is approved and executed with a newer fencing token",
    14: "connectivity is restored: the agent says the rule is gone",
    15: "the restoration is verified independently: the agent's later report agrees and the case is closed as released",
    16: "a second trigger: the verified earlier outcome is part of the next decision",
    17: "a second tenant endpoint runs the flow and the first tenant is unaffected",
    18: "a controlled collector failure is healed by GCRF's verified recovery workflow",
    19: "the incident story comes from stored records and lists the id of every record",
    20: "the second story names the earlier outcome that informed the decision",
    21: "a candidate model goes through evaluation, shadow, approval, signing and promotion",
}
NOT_RUN[21] = (NAMES[21], "covered by model_pipeline tests (build / shadow / promote / rollback), not part of this run")


class TenantAgent(IsoAgent):
    """The stand-in agent of the second tenant's endpoint (FakeAgent polls one fixed endpoint, so this overrides the loop)."""
    def __init__(self, tel, tenant, endpoint, **kw):
        super().__init__(tel, **kw)
        self.tenant, self.endpoint = tenant, endpoint

    def run(self):
        while not self.stop:
            with G.connect() as c:
                rows = commands.claim(c, self.tenant, self.endpoint)
            for r in rows:
                env = signing.verify(r["envelope"].encode() if isinstance(r["envelope"], str) else r["envelope"], r["signature"], AGENT_TRUST)
                if env is None:
                    outcome, res = "rejected", {"reason": "bad_signature"}
                else:
                    self.seen.append(env["action_class"])
                    outcome, res = self.result(env)
                with G.connect() as c:
                    commands.complete(c, self.tenant, self.endpoint, r["command_id"], outcome, __import__("json").dumps(res))
            time.sleep(0.05)


class Acceptance(Desk):
    allow = ("isolate_network", "release_isolation", "restart_collector")

    def test_the_lifecycle(self):
        report = {"stage": 1, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "steps": []}
        done = {}

        def step(n, fn):
            t0 = time.time()
            try:
                ev = fn() or {}
            except BaseException as e:
                done[n] = {"n": n, "name": NAMES[n], "status": "fail", "error": "%s: %s" % (type(e).__name__, str(e)[:300])}
                raise
            done[n] = {"n": n, "name": NAMES[n], "status": "pass", "evidence": ev, "seconds": round(time.time() - t0, 2)}

        try:
            self._run(step)
        finally:
            for n in range(1, 22):
                if n in done:
                    report["steps"].append(done[n])
                elif n in NOT_RUN:
                    report["steps"].append({"n": n, "name": NOT_RUN[n][0], "status": "not_run", "reason": NOT_RUN[n][1]})
                else:
                    report["steps"].append({"n": n, "name": NAMES[n], "status": "not_run", "reason": "an earlier step failed"})
            c = {k: sum(1 for s in report["steps"] if s["status"] == k) for k in ("pass", "fail", "not_run")}
            report["summary"] = c
            report["result"] = "pass" if c["fail"] == 0 and sum(1 for s in report["steps"] if s["status"] == "not_run" and s["n"] > 3 and s["n"] != 21) == 0 else "fail"
            path = os.environ.get("GHOST_ACCEPTANCE_REPORT")
            if path:
                with open(path, "w") as f:
                    json.dump(report, f, indent=2, default=str)
            print("\nacceptance stage 1: %d pass, %d fail, %d not run" % (c["pass"], c["fail"], c["not_run"]))
            for s in report["steps"]:
                print("  %2d %-8s %s" % (s["n"], s["status"], s["name"]))

    def _run(self, step):
        ag = self.iso_agent()
        warm = store.acquire_lease(RES, "warm-up", 60)         # fencing tokens only ever rise: an earlier holder makes a stale one possible
        store.release_lease(RES, "warm-up", warm)
        prober = FakeProbe(ready=True, blocked=True)
        ad = self.adapter(prober=prober)
        ctx_ = {}

        def s4():
            with G.connect() as c:
                stores.upsert_incident(c, incident())
                stores.upsert_alert(c, {"alert_id": "a1", "incident_id": "inc-1", "tenant_id": T, "source": "ransomware", "severity": "critical",
                                        "ts": datetime.now(timezone.utc).isoformat(), "pid": 4, "host": "h", "comm": "enc.exe",
                                        "reason": "mass file encryption in /home"})
                row = c.execute("SELECT tenant_id, severity FROM incidents WHERE incident_id = 'inc-1'").fetchone()
            self.assertEqual((row["tenant_id"], row["severity"]), (T, "critical"))
            return {"incident_id": "inc-1", "tenant": T}
        step(4, s4)

        def s5():
            self.assertEqual(D.propose_from_incidents(), 1)
            p, = self.proposals()
            self.assertEqual((p["status"], p["tenant_id"], p["incident_id"], p["source"]), ("pending", T, "inc-1", "incident"))
            self.assertEqual(ag.seen, [])
            ctx_["pid"] = str(p["proposal_id"])
            self.assertEqual(D.execute_approved(self.adapters(ad), simulate=False), 0)     # nothing approved: nothing happens
            self.assertEqual((ag.seen, self.status()), ([], "active"))
            return {"proposal_id": ctx_["pid"], "sent_to_agent": 0}
        step(5, s5)

        def s6():
            with self.assertRaises(D.DeskError):
                D.approve(ctx_["pid"], "gcrf-incident-bridge")
            with self.assertRaises(D.DeskError):
                D.approve(ctx_["pid"], "")
            D.approve(ctx_["pid"], "bob-operator", "confirmed with the machine's owner")
            p, = self.proposals()
            self.assertEqual((p["status"], p["decided_by"]), ("approved", "bob-operator"))
            return {"approved_by": "bob-operator", "requester_refused": True}
        step(6, s6)

        def s7():
            self.assertEqual(D.execute_approved(self.adapters(ad), simulate=False), 1)
            p, = self.proposals()
            self.assertEqual(p["status"], "executed")
            tok = p["result"]["fencing_token"]
            self.assertTrue(tok and tok > 0)
            self.assertEqual(ag.params[0]["fencing_token"], tok)
            self.assertEqual(ag.seen[:2], ["isolate_network", "report_status"])
            with G.connect() as c:
                rows = c.execute("SELECT kind, status FROM commands WHERE tenant_id = %s AND endpoint_id = %s ORDER BY created_at", (T, E)).fetchall()
            self.assertEqual([(r["kind"], r["status"]) for r in rows][:2], [("isolate_network", "done"), ("report_status", "done")])
            ctx_["token"] = tok
            return {"fencing_token": tok, "commands": [r["kind"] for r in rows]}
        step(7, s7)

        def s8():
            self.assertTrue(ag.iso)
            self.assertEqual(self.status(), "isolated")
            d = dict(self.audit_events())["isolated_by_gcrf"]
            self.assertEqual(d["rule_hash"], "h" * 64)
            return {"rule_hash": d["rule_hash"][:12] + "...", "endpoint_status": "isolated"}
        step(8, s8)

        def s9():
            d = dict(self.audit_events())["isolated_by_gcrf"]
            self.assertEqual(d["external_witness"], "blocked")
            return {"external_witness": d["external_witness"], "note": "stand-in probe; the real network probe is stage 2"}
        step(9, s9)

        def s10():
            self.assertGreater(ctx_["token"], 1)
            with self.assertRaises(ActionFailed):                   # a stale fencing token is refused by the endpoint
                ad.channel.send(T, E, "release_isolation", {"fencing_token": ctx_["token"] - 1}, wait_s=3, key="stale-release")
            self.assertTrue(ag.iso)
            self.assertEqual(self.status(), "isolated")
            return {"stale_release_rejected": True, "still_isolated": True,
                    "note": "the signed command path stays open for release; the network-level management allowance is proven in stage 2"}
        step(10, s10)

        def s11():
            with G.connect() as c:
                o = c.execute("SELECT verification FROM response_outcomes WHERE incident_id = 'inc-1'").fetchone()
            ws = o["verification"]["witnesses"]
            srcs = {w["source"] for w in ws if w["ok"]}
            self.assertTrue({"endpoint_self", "control_plane"} <= srcs, srcs)
            self.assertEqual(sorted(w["name"] for w in ws), ["isolation_command_result", "isolation_external_probe", "isolation_live_state"])
            return {"witnesses": [w["name"] for w in ws], "independent_sources": sorted(srcs)}
        step(11, s11)

        def s12():
            with G.connect() as c:
                o = c.execute("SELECT * FROM response_outcomes WHERE incident_id = 'inc-1'").fetchone()
            self.assertEqual((o["tenant_id"], o["endpoint_id"], o["decision"], o["decided_by"], o["outcome"]), (T, E, "isolate", "bob-operator", "isolated"))
            self.assertEqual(o["fencing_token"], ctx_["token"])
            self.assertTrue(o["recovery_id"] and o["command_ids"] and o["verification"]["witnesses"])
            ctx_["outcome_id"] = str(o["outcome_id"])
            return {"outcome_id": ctx_["outcome_id"], "recovery_id": str(o["recovery_id"]), "commands": len(o["command_ids"])}
        step(12, s12)

        def s13():
            self.assertTrue(ad.release_isolation("operator-bob"))
            self.assertGreater(ag.params[-1]["fencing_token"], ctx_["token"])
            return {"release_token": ag.params[-1]["fencing_token"], "isolation_token": ctx_["token"]}
        step(13, s13)

        def s14():
            self.assertFalse(ag.iso)
            self.assertEqual(self.status(), "active")
            return {"agent_isolated": False, "endpoint_status": "active"}
        step(14, s14)

        def s15():
            self.assertEqual(ag.seen[-2:], ["release_isolation", "report_status"])
            with G.connect() as c:
                o = c.execute("SELECT outcome, released_by FROM response_outcomes WHERE incident_id = 'inc-1'").fetchone()
            self.assertEqual((o["outcome"], o["released_by"]), ("released", "operator-bob"))
            return {"outcome": "released", "released_by": "operator-bob"}
        step(15, s15)

        def s16():
            with G.connect() as c:
                O.set_verdict(c, ctx_["outcome_id"], "analyst-carol", "true_positive", "confirmed: ransomware test")
                stores.upsert_incident(c, incident(iid="inc-2"))
            self.assertEqual(D.propose_from_incidents(), 1)
            p = [x for x in self.proposals() if x["incident_id"] == "inc-2"][0]
            h = p["evidence"]["history"]
            self.assertEqual((h["advice"], h["true_positive"], h["cases"]), ("proven", 1, 1))
            self.assertIn("confirmed attacks", h["note"])
            ctx_["pid2"] = str(p["proposal_id"])
            return {"proposal_id": ctx_["pid2"], "history": {k: h[k] for k in ("advice", "true_positive", "false_positive", "cases", "note")},
                    "automatic_isolation": False}
        step(16, s16)

        def s17():
            before = {"a_status": self.status(), "a_seen": list(ag.seen), "a_cmds": self.count_cmds(T)}
            with G.connect() as c:
                stores.upsert_endpoint(c, T2, E2, "hb", "linux", "1.0")
                commands.set_policy(c, T2, list(commands.DEFAULT_ALLOWED) + ["isolate_network", "release_isolation"], "test")
                stores.upsert_incident(c, incident(iid="inc-b1", tenant=T2, host="hb"))
            agb = TenantAgent(self.tel, T2, E2)
            agb.start()
            self.agents.append(agb)
            adb = EndpointAdapter(T2, E2, self.channel, self.tel, silence_s=120, sustain=1, wait_s=4, fresh_wait_s=3, prober=FakeProbe(True, True))
            self.assertEqual(D.propose_from_incidents(), 1)
            pb = [x for x in self.proposals() if x["incident_id"] == "inc-b1"][0]
            self.assertEqual(pb["tenant_id"], T2)
            hb = pb["evidence"]["history"]
            self.assertEqual((hb["cases"], hb["advice"]), (0, "normal"))          # tenant 1's verdict does not leak into tenant 2
            D.approve(str(pb["proposal_id"]), "dana-operator-t2", "approved for tenant 2")
            self.assertEqual(D.execute_approved({RES2: (T2, adb)}, simulate=False), 1)
            with G.connect() as c:
                st2 = c.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (T2, E2)).fetchone()["status"]
                other = c.execute("SELECT count(*) AS n FROM commands WHERE tenant_id = %s AND endpoint_id = %s", (T2, E)).fetchone()["n"]
            self.assertEqual(st2, "isolated")
            self.assertEqual(other, 0)
            self.assertEqual({"a_status": self.status(), "a_seen": list(ag.seen), "a_cmds": self.count_cmds(T)}, before)
            with G.connect() as c:
                with self.assertRaises(X.ExplainError):
                    X.explain(c, T, "inc-b1")
                with self.assertRaises(X.ExplainError):
                    X.explain(c, T2, "inc-1")
            self.assertTrue(adb.release_isolation("operator-dana"))
            self.assertEqual(self.status(), before["a_status"])
            return {"tenant_2_isolated_then_released": True, "tenant_1_unchanged": True, "history_leak": False, "explain_cross_tenant_refused": True}
        step(17, s17)

        def s18():
            ag.up, ag.stalled = False, False
            res = self.engine().run(T, RES, self.adapter())
            self.assertEqual(res.outcome, "committed", res.reason)
            self.assertTrue(ag.up)
            self.assertIn("restart_collector", ag.seen)
            return {"recovery_id": str(res.recovery_id), "outcome": res.outcome}
        step(18, s18)

        def s19():
            with G.connect() as c:
                e = X.explain(c, T, "inc-1")
                r = e["records"]
                self.assertEqual(r["incident"], "inc-1")
                self.assertEqual(r["outcome"], ctx_["outcome_id"])
                self.assertEqual(r["proposal"], ctx_["pid"])
                self.assertTrue(r["recovery"] and r["commands"] and r["alerts"] == ["a1"])
                for table, col, val in (("incidents", "incident_id", r["incident"]), ("isolation_proposals", "proposal_id", r["proposal"]),
                                        ("response_outcomes", "outcome_id", r["outcome"]), ("alerts", "alert_id", r["alerts"][0])):
                    self.assertIsNotNone(c.execute("SELECT 1 FROM %s WHERE %s::text = %%s" % (table, col), (val,)).fetchone(), table)
                for cid in r["commands"]:
                    self.assertIsNotNone(c.execute("SELECT 1 FROM commands WHERE command_id::text = %s", (cid,)).fetchone())
            text = " ".join(e["narrative"])
            for needle in ("bob-operator", "operator-bob", "analyst-carol", "true_positive"):
                self.assertIn(needle, text)
            self.assertEqual(e["gaps"], [])
            json.dumps(e, default=str)
            return {"records": {k: (v if not isinstance(v, list) else len(v)) for k, v in r.items()}, "gaps": 0}
        step(19, s19)

        def s20():
            with G.connect() as c:
                e = X.explain(c, T, "inc-2")
            self.assertEqual(e["records"]["earlier_outcomes"], [ctx_["outcome_id"]])
            text = " ".join(e["narrative"])
            self.assertIn("History:", text)
            self.assertIn("confirmed attacks", text)
            return {"earlier_outcomes": e["records"]["earlier_outcomes"], "history_sentence": [p for p in e["narrative"] if p.startswith("History:")][0]}
        step(20, s20)

    def count_cmds(self, tenant):
        with G.connect() as c:
            return c.execute("SELECT count(*) AS n FROM commands WHERE tenant_id = %s", (tenant,)).fetchone()["n"]


if __name__ == "__main__":
    unittest.main()
