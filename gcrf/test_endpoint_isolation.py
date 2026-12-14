"""GCRF network isolation through the real command store and signing, with a fake agent that behaves like the Rust one
(fencing floor, rule hash, live-state report). Run (repo root):
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_endpoint_isolation -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import json
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from control import commands                                             # noqa: E402
from gcrf import store                                                   # noqa: E402
from gcrf.endpoint import IsolationUnconfirmed                           # noqa: E402
from gcrf.engine import Ctx, Diagnosis, LeaseLost                        # noqa: E402
from gcrf.executor import ActionFailed, ChannelError                     # noqa: E402
from gcrf.probe import TcpProbe                                          # noqa: E402
from gcrf.test_endpoint import Base, FakeAgent, T, E, RES, setUpModule, tearDownModule   # noqa: E402,F401


class IsoAgent(FakeAgent):
    """Adds isolate_network / release_isolation / the isolation block of report_status, with the real fencing rule."""
    def __init__(self, tel, live_hash=None, claim_isolated=True, **kw):
        super().__init__(tel, **kw)
        self.iso, self.floor, self.hash, self.params = False, 0, "h" * 64, []
        self.live_hash, self.claim_isolated = live_hash, claim_isolated

    def result(self, env):
        a, prm = env["action_class"], env["parameters"]
        if a == "isolate_network":
            self.params.append(dict(prm))
            if prm.get("fencing_token", 0) < self.floor:
                return "rejected", {"reason": "stale_fencing_token", "highest_token": self.floor}
            self.floor, self.iso = prm["fencing_token"], self.claim_isolated
            return "succeeded", {"isolated": self.claim_isolated, "rule_hash": self.hash, "expires_at": int(time.time()) + prm.get("max_seconds", 3600)}
        if a == "release_isolation":
            self.params.append(dict(prm))
            if prm.get("fencing_token", 0) < self.floor:
                return "rejected", {"reason": "stale_fencing_token", "highest_token": self.floor}
            self.floor, self.iso = prm["fencing_token"], False
            return "succeeded", {"released": True, "table_present": False}
        if a == "report_status":
            _, r = super().result(env)
            r["isolation"] = ({"active": True, "table_present": True, "live_rule_hash": self.live_hash or self.hash, "applied_rule_hash": self.hash}
                              if self.iso else {"active": False, "highest_fencing_token": self.floor})
            return "succeeded", r
        return super().result(env)


class FakeProbe:
    def __init__(self, ready=True, blocked=True):
        self.r, self.b = ready, blocked

    def ready(self, tenant, endpoint):
        return self.r

    def blocked(self, tenant, endpoint):
        return self.b


class Iso(Base):
    allow = ("isolate_network", "release_isolation")

    def iso_agent(self, **kw):
        a = IsoAgent(self.tel, **kw)
        a.start()
        self.agents.append(a)
        return a

    def ctx(self, holder="t1"):
        token = store.acquire_lease(RES, holder, 60)
        return Ctx("rec-1", T, RES, {"capsule_id": None}, holder, token, {}, Diagnosis("compromise"))

    def auto_engine(self):
        """The explicit opt-out (GCRF_ISOLATION_APPROVAL=off): these tests exercise the isolation mechanism itself, not the approval desk."""
        from gcrf.engine import Engine
        from gcrf.test_endpoint import CTRUST
        return Engine(trust=CTRUST, simulate=False, holder="t1", isolation_approval=False)

    def status(self):
        with G.connect() as c:
            return c.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (T, E)).fetchone()["status"]

    def audit_events(self):
        with G.connect() as c:
            return [(r["event"], r["detail"]) for r in c.execute("SELECT event, detail FROM command_audit ORDER BY audit_id").fetchall()]


class IsolateTests(Iso):
    def test_isolation_sends_the_lease_token_and_marks_the_endpoint_only_after_two_agree(self):
        ag = self.iso_agent()
        ctx = self.ctx()
        self.assertTrue(self.adapter().isolate(ctx))
        self.assertEqual(self.status(), "isolated")
        self.assertEqual(ag.seen, ["isolate_network", "report_status"])
        self.assertEqual(ag.params[0]["fencing_token"], ctx.token)
        self.assertEqual(ag.params[0]["max_seconds"], 3600)
        ev = dict(self.audit_events())
        d = ev["isolated_by_gcrf"]
        self.assertEqual((d["fencing_token"], d["rule_hash"], d["external_witness"]), (ctx.token, "h" * 64, "unavailable"))
        self.assertEqual([w["name"] for w in d["witnesses"]], ["isolation_command_result", "isolation_live_state"])

    def test_the_isolation_deadline_comes_from_configuration(self):
        ag = self.iso_agent()
        os.environ["GCRF_ISOLATION_SECONDS"] = "600"
        try:
            self.adapter().isolate(self.ctx())
        finally:
            del os.environ["GCRF_ISOLATION_SECONDS"]
        self.assertEqual(ag.params[0]["max_seconds"], 600)

    def test_policy_that_does_not_allow_isolation_refuses_and_nothing_reaches_the_agent(self):
        with G.connect() as c:
            commands.set_policy(c, T, list(commands.DEFAULT_ALLOWED), "test")
        ag = self.iso_agent()
        with self.assertRaises(ChannelError):
            self.adapter().isolate(self.ctx())
        self.assertEqual((ag.seen, self.status()), ([], "active"))

    def test_unreachable_agent_fails_and_the_endpoint_stays_active(self):
        with self.assertRaises(ChannelError):
            self.adapter(wait_s=1).isolate(self.ctx())
        self.assertEqual(self.status(), "active")

    def test_a_lost_lease_sends_nothing(self):
        ag = self.iso_agent()
        ctx = self.ctx()
        store.release_lease(RES, "t1", ctx.token)
        with self.assertRaises(LeaseLost):
            self.adapter().isolate(ctx)
        self.assertEqual(ag.seen, [])

    def test_agent_that_says_not_isolated_is_not_accepted(self):
        self.iso_agent(claim_isolated=False)
        with self.assertRaises(IsolationUnconfirmed):
            self.adapter().isolate(self.ctx())
        self.assertEqual(self.status(), "active")
        self.assertIn("isolation_unconfirmed", [e for e, _ in self.audit_events()])

    def test_live_kernel_state_that_differs_from_what_was_applied_is_not_accepted(self):
        self.iso_agent(live_hash="x" * 64)
        with self.assertRaises(IsolationUnconfirmed):
            self.adapter().isolate(self.ctx())
        self.assertEqual(self.status(), "active")
        ev = dict(self.audit_events())
        self.assertEqual(ev["isolation_unconfirmed"]["stage"], "live_state")

    def test_a_stale_lease_token_is_refused_by_the_agent(self):
        ag = self.iso_agent()
        ag.floor = 10 ** 9                      # the agent has already obeyed a newer controller
        with self.assertRaises(ActionFailed) as cm:
            self.adapter().isolate(self.ctx())
        self.assertEqual(cm.exception.result["reason"], "stale_fencing_token")
        self.assertEqual(self.status(), "active")


class ExternalWitness(Iso):
    def test_external_probe_that_confirms_the_block_is_recorded(self):
        self.iso_agent()
        self.adapter(prober=FakeProbe(ready=True, blocked=True)).isolate(self.ctx())
        d = dict(self.audit_events())["isolated_by_gcrf"]
        self.assertEqual(d["external_witness"], "blocked")
        self.assertIn("isolation_external_probe", [w["name"] for w in d["witnesses"]])

    def test_endpoint_still_reachable_from_outside_is_not_accepted(self):
        self.iso_agent()
        with self.assertRaises(IsolationUnconfirmed):
            self.adapter(prober=FakeProbe(ready=True, blocked=False)).isolate(self.ctx())
        self.assertEqual(self.status(), "active")
        self.assertEqual(dict(self.audit_events())["isolation_unconfirmed"]["stage"], "external_probe")

    def test_a_probe_that_was_not_ready_before_is_not_evidence(self):
        self.iso_agent()
        self.adapter(prober=FakeProbe(ready=False, blocked=True)).isolate(self.ctx())
        self.assertEqual(dict(self.audit_events())["isolated_by_gcrf"]["external_witness"], "unavailable")

    def test_a_probe_that_cannot_decide_leaves_the_witness_unavailable(self):
        self.iso_agent()
        self.adapter(prober=FakeProbe(ready=True, blocked=None)).isolate(self.ctx())
        self.assertEqual(dict(self.audit_events())["isolated_by_gcrf"]["external_witness"], "unavailable")


class ReleaseTests(Iso):
    def test_release_uses_a_newer_token_and_marks_the_endpoint_active_after_the_agent_agrees(self):
        ag = self.iso_agent()
        ctx = self.ctx()
        a = self.adapter()
        a.isolate(ctx)
        store.release_lease(RES, "t1", ctx.token)
        self.assertEqual(self.status(), "isolated")
        self.assertTrue(a.release_isolation())
        self.assertEqual(self.status(), "active")
        self.assertGreater(ag.params[-1]["fencing_token"], ctx.token)
        self.assertFalse(ag.iso)
        self.assertIn("released_by_gcrf", [e for e, _ in self.audit_events()])

    def test_only_release_is_deliverable_while_isolated(self):
        self.iso_agent()
        a = self.adapter()
        a.isolate(self.ctx())
        with self.assertRaises(ChannelError):
            a.channel.send(T, E, "report_status", {}, wait_s=1)

    def test_release_is_refused_while_another_controller_holds_the_lease(self):
        self.iso_agent()
        a = self.adapter()
        a.isolate(self.ctx())                    # the isolating controller still holds its lease
        with self.assertRaises(ChannelError):
            a.release_isolation()
        self.assertEqual(self.status(), "isolated")


class EngineIntegration(Iso):
    def test_a_compromise_is_really_isolated_by_the_engine(self):
        ag = self.iso_agent()
        self.tel.canary_hits = lambda tenant, window: 2
        res = self.auto_engine().run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "isolated", res.reason)
        self.assertEqual(ag.seen, ["isolate_network", "report_status"])
        self.assertTrue(ag.iso)
        self.assertEqual(self.status(), "isolated")

    def test_a_compromise_whose_isolation_cannot_be_proven_is_escalated_not_called_isolated(self):
        self.iso_agent(live_hash="x" * 64)
        self.tel.canary_hits = lambda tenant, window: 2
        res = self.auto_engine().run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "escalated")
        self.assertEqual(self.status(), "active")


class ProbeTests(unittest.TestCase):
    def test_probe_semantics(self):
        import socket
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        p = TcpProbe({"t/e": "127.0.0.1:%d" % port}, timeout_s=1)
        self.assertTrue(p.ready("t", "e"))
        self.assertIs(p.blocked("t", "e"), False)                # answering = not blocked
        srv.close()
        self.assertFalse(p.ready("t", "e"))
        self.assertIs(p.blocked("t", "e"), False)                # refused = the host still answers = not blocked
        self.assertIsNone(p.blocked("t", "other"))               # unconfigured = unknown
        self.assertIsNone(TcpProbe.from_env() if not os.environ.get("GCRF_ISOLATION_PROBE") else None)


if __name__ == "__main__":
    unittest.main()
