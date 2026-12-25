"""GCRF tests: capsule schema and signatures, leases and fencing, the eight-stage transaction, the safety
rules (compromise never healed, no self-attested proof, lease loss, approval gates) and the anti-abuse
controls. Real PostgreSQL:
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_gcrf -v     (repo root)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import copy
import os
import sys
import unittest

import psycopg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import ghostit_db as G                                   # noqa: E402
from gcrf import capsule as C                            # noqa: E402
from gcrf import governor, store                         # noqa: E402
from gcrf.adapters import ConsumerLagAdapter, ProbeError  # noqa: E402
from gcrf.engine import Adapter, Diagnosis, Engine, LeaseLost, Witness  # noqa: E402

PRIV, PUB = C.generate_keypair()
TRUST = {"test-signer": {"ed25519": PUB}}
BASE = {
    "capsule_id": "gcrf.sim.recover", "version": "1.0.0", "signer": "test-signer",
    "scope": {"component": "sim", "classifications": ["benign_failure"]},
    "causal_signature": ["svc_down"], "preconditions": ["checkpoint_ok"],
    "risk_envelope": {"max_blast_radius": 2, "autonomy_tier": 1},
    "actions": [{"type": "stage_config", "idempotent": True, "timeout_seconds": 20},
                {"type": "restart_service", "idempotent": True, "timeout_seconds": 20}],
    "rollback": "restore_previous_config", "verification": ["probe_ok", "heartbeat_fresh"],
    "min_independent_witnesses": 2,
    "recovery_budget": {"max_attempts": 2, "cooldown_seconds": 100, "lease_ttl_seconds": 60},
    "approval_tier": "auto",
}


def manifest(**kw):
    m = copy.deepcopy(BASE)
    m.update(kw)
    return m


def publish(m, key=PRIV):
    store.publish_capsule(m, C.sign(m, key), C.digest(m))
    return m


def sql(q, *a):
    with G.connect(DSN) as c:
        return c.execute(q, a).fetchall() if q.lstrip().upper().startswith("SELECT") else c.execute(q, a)


def setUpModule():
    os.environ["GHOST_PG_DSN"] = DSN


def tearDownModule():
    if G._pool is not None:
        G._pool.close()


class Sim(Adapter):
    component = "sim"

    def __init__(self, classification="benign_failure", signals=("svc_down",), impact=None, witnesses=None,
                 fail_action=None, rollback_ok=True, isolate_ok=True):
        self.classification, self.signals = classification, set(signals)
        self._impact = impact or {"criticality_score": 10, "blast_radius_count": 1, "unknown_dependencies": False}
        self.witnesses = witnesses or {"probe_ok": ("functional", True), "heartbeat_fresh": ("control_plane", True)}
        self.fail_action, self.rollback_ok, self.isolate_ok = fail_action, rollback_ok, isolate_ok
        self.calls, self.cmds, self.on_action = [], [], None

    def supported_actions(self): return {"stage_config", "restart_service"}
    def observe(self, resource): return {"diverged": True, "heartbeat_age_s": 400}
    def diagnose(self, resource, obs): return Diagnosis(self.classification, self.signals, 0.9)
    def impact(self, resource): return self._impact
    def precondition(self, name, resource, obs, diag): return name == "checkpoint_ok"
    def checkpoint(self, resource): return {"config_ref": "cfg-1"}

    def run_action(self, action, ctx, index):
        self.calls.append(action["type"])
        self.cmds.append(ctx.command_id(index))
        if self.on_action:
            self.on_action(ctx)
        if self.fail_action == action["type"]:
            raise RuntimeError("action failed")
        return {"ok": True}

    def witness(self, name, ctx):
        src, ok = self.witnesses[name]
        return Witness(name, ok, src, {})

    def rollback(self, ctx):
        self.calls.append("rollback")
        return self.rollback_ok

    def isolate(self, ctx):
        self.calls.append("isolate")
        return self.isolate_ok


def engine(**kw):
    kw.setdefault("simulate", False)
    kw.setdefault("limits", governor.Limits(global_per_hour=100, tenant_per_hour=100, breaker_failures=3, breaker_open_s=900))
    return Engine(trust=TRUST, holder="ctl-A", **kw)


class Base(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)


class CapsuleSchema(unittest.TestCase):
    def test_good_manifest_passes(self):
        C.validate(manifest())

    def test_each_safety_requirement_is_enforced(self):
        bad = [
            ("causal_signature", []), ("verification", []), ("rollback", ""), ("approval_tier", "root"),
            ("actions", []), ("actions", [{"type": "x", "idempotent": False}]),
            ("actions", [{"type": "x", "idempotent": True, "timeout_seconds": 9999}]),
            ("recovery_budget", {"max_attempts": 0, "cooldown_seconds": 1, "lease_ttl_seconds": 1}),
            ("recovery_budget", None), ("scope", {}), ("min_independent_witnesses", 0),
            ("expires_at", "next tuesday"),
        ]
        for k, v in bad:
            with self.assertRaises(C.CapsuleError, msg=k):
                C.validate(manifest(**{k: v}))


class Signatures(unittest.TestCase):
    def test_sign_and_verify(self):
        m = manifest()
        self.assertTrue(C.verify(m, C.sign(m, PRIV), TRUST))

    def test_tampered_manifest_fails(self):
        m = manifest()
        sig = C.sign(m, PRIV)
        m["actions"][1]["type"] = "format_disk"
        self.assertFalse(C.verify(m, sig, TRUST))

    def test_unknown_signer_wrong_key_and_garbage_fail_closed(self):
        m = manifest()
        sig = C.sign(m, PRIV)
        self.assertFalse(C.verify(manifest(signer="someone-else"), sig, TRUST))
        other_priv, _ = C.generate_keypair()
        self.assertFalse(C.verify(m, C.sign(m, other_priv), TRUST))
        for junk in (None, {}, {"ed25519": "zz"}, {"ed25519": 5}, "x"):
            self.assertFalse(C.verify(m, junk, TRUST))
        self.assertFalse(C.verify(m, sig, {"test-signer": {"ed25519": PUB, "ml-dsa-65": "00"}}))   # unverifiable algorithm


class Leases(Base):
    def test_exclusive_then_takeover_after_expiry_with_higher_token(self):
        t1 = store.acquire_lease("r", "A", 60)
        self.assertIsNotNone(t1)
        self.assertIsNone(store.acquire_lease("r", "B", 60))
        self.assertTrue(store.lease_valid("r", "A", t1))
        sql("UPDATE gcrf_leases SET expires_at = now() - interval '1 second'")
        self.assertFalse(store.lease_valid("r", "A", t1))
        t2 = store.acquire_lease("r", "B", 60)
        self.assertGreater(t2, t1)
        self.assertFalse(store.lease_valid("r", "A", t1))          # the stale holder is fenced out
        self.assertFalse(store.release_lease("r", "A", t1))        # and cannot release the new lease
        self.assertTrue(store.release_lease("r", "B", t2))


class Transaction(Base):
    def test_commit_runs_all_eight_stages_with_independent_proof(self):
        publish(manifest())
        a = Sim()
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "committed")
        rec = store.get_recovery(r.recovery_id)
        self.assertEqual(rec["state"], "committed")
        self.assertIsNotNone(rec["time_to_recovery_s"])
        self.assertEqual([s["stage"] for s in rec["stages"]], [1, 2, 3, 4, 5, 6, 6, 7])
        self.assertEqual(a.calls, ["stage_config", "restart_service"])
        self.assertEqual(a.cmds, [r.recovery_id + ":0", r.recovery_id + ":1"])      # stable ids: a replay is recognisable
        self.assertEqual(rec["fingerprint"]["diagnosis"]["classification"], "benign_failure")
        self.assertEqual(sql("SELECT count(*) AS n FROM gcrf_leases")[0]["n"], 0)    # lease released

    def test_simulation_runs_stages_1_to_5_and_executes_nothing(self):
        publish(manifest())
        a = Sim()
        r = engine(simulate=True).run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "simulated")
        self.assertEqual(a.calls, [])
        rec = store.get_recovery(r.recovery_id)
        self.assertTrue(rec["simulated"])
        self.assertEqual(rec["stages"][-1]["name"], "planned_repair")

    def test_healthy_resource_creates_no_record(self):
        class Fine(Sim):
            def observe(self, resource): return {"diverged": False}
        self.assertEqual(engine().run("t", "r", Fine()).outcome, "healthy")
        self.assertEqual(sql("SELECT count(*) AS n FROM gcrf_recoveries")[0]["n"], 0)

    def test_failed_proof_rolls_back_and_is_never_reported_healthy(self):
        publish(manifest())
        a = Sim(witnesses={"probe_ok": ("functional", False), "heartbeat_fresh": ("control_plane", True)})
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "rolled_back")
        self.assertEqual(a.calls[-1], "rollback")
        self.assertEqual(store.get_recovery(r.recovery_id)["state"], "rolled_back")

    def test_self_reported_evidence_alone_cannot_commit(self):
        publish(manifest())
        a = Sim(witnesses={"probe_ok": ("endpoint_self", True), "heartbeat_fresh": ("endpoint_self", True)})
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "rolled_back")
        self.assertIn("self-reported", r.reason)

    def test_one_independent_source_is_not_a_quorum(self):
        publish(manifest())
        a = Sim(witnesses={"probe_ok": ("functional", True), "heartbeat_fresh": ("functional", True)})
        self.assertEqual(engine().run("t", "svc:agent", a).outcome, "rolled_back")

    def test_action_failure_rolls_back_without_running_later_actions(self):
        publish(manifest())
        a = Sim(fail_action="stage_config")
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "rolled_back")
        self.assertEqual(a.calls, ["stage_config", "rollback"])

    def test_failed_rollback_isolates_and_escalates(self):
        publish(manifest())
        a = Sim(fail_action="restart_service", rollback_ok=False)
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "isolated")
        self.assertEqual(a.calls[-2:], ["rollback", "isolate"])

    def test_failed_rollback_and_failed_isolation_is_escalated_never_reported_isolated(self):
        publish(manifest())
        a = Sim(fail_action="restart_service", rollback_ok=False, isolate_ok=False)
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "escalated")
        self.assertEqual(a.calls[-2:], ["rollback", "isolate"])
        row = sql("SELECT state, stages FROM gcrf_recoveries WHERE recovery_id = %s", r.recovery_id)[0]
        self.assertEqual(row["state"], "escalated")
        self.assertEqual([st["ok"] for st in row["stages"] if st["name"] == "isolate"], [False])

    def test_lost_lease_stops_everything_and_does_not_roll_back(self):
        publish(manifest())
        a = Sim()
        a.on_action = lambda ctx: sql("UPDATE gcrf_leases SET holder = 'ctl-B', fencing_token = fencing_token + 100")
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "aborted")
        self.assertEqual(a.calls, ["stage_config"])               # the second action never ran, no rollback by the stale holder
        self.assertNotIn("rollback", a.calls)

    def test_second_controller_cannot_repair_the_same_resource(self):
        publish(manifest())
        store.acquire_lease("svc:agent", "ctl-B", 60)
        self.assertEqual(engine().run("t", "svc:agent", Sim()).outcome, "lease_busy")


class Safety(Base):
    def test_compromise_is_isolated_never_restored(self):
        publish(manifest(scope={"component": "sim", "classifications": ["benign_failure", "misconfiguration"]}))
        a = Sim(classification="tampering", signals=("svc_down", "binary_hash_mismatch"))
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "isolated")
        self.assertEqual(a.calls, ["isolate"])
        self.assertNotIn("restart_service", a.calls)

    def test_compromise_whose_isolation_fails_is_escalated_not_isolated(self):
        a = Sim(classification="tampering", signals=("svc_down", "binary_hash_mismatch"), isolate_ok=False)
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "escalated")
        self.assertEqual(a.calls, ["isolate"])
        self.assertEqual(sql("SELECT state FROM gcrf_recoveries WHERE recovery_id = %s", r.recovery_id)[0]["state"], "escalated")

    def test_only_gcrf_actions_enabled_arms_gcrf(self):
        from gcrf import engine as E
        saved = {k: os.environ.pop(k, None) for k in ("GCRF_ACTIONS_ENABLED", "GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED")}
        try:
            os.environ["GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED"] = "true"
            self.assertFalse(E.actions_enabled(), "the old shared switch must not arm GCRF")
            self.assertTrue(Engine(trust=TRUST, holder="x").simulate)
            for v, want in (("true", True), ("1", True), ("YES", True), ("false", False), ("", False), ("maybe", False)):
                os.environ["GCRF_ACTIONS_ENABLED"] = v
                self.assertEqual(E.actions_enabled(), want, v)
        finally:
            for k, v in saved.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v

    def test_compromise_in_simulation_only_plans_isolation(self):
        a = Sim(classification="compromise")
        r = engine(simulate=True).run("t", "svc:agent", a)
        self.assertEqual((r.outcome, a.calls), ("simulated", []))

    def test_no_matching_capsule_escalates_once(self):
        publish(manifest())
        a = Sim(signals=("something_else",))
        e = engine()
        self.assertEqual(e.run("t", "svc:agent", a).outcome, "no_capsule")
        e.run("t", "svc:agent", a)
        self.assertEqual(sql("SELECT count(*) AS n FROM gcrf_recoveries WHERE state = 'no_capsule'")[0]["n"], 1)

    def test_unsigned_tampered_revoked_and_expired_capsules_are_never_selected(self):
        m = publish(manifest())
        sql("UPDATE gcrf_capsules SET manifest = jsonb_set(manifest, '{actions,1,type}', '\"format_disk\"')")
        self.assertEqual(engine().run("t", "r", Sim()).outcome, "no_capsule")                # content no longer matches the signature
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        publish(manifest())
        store.revoke_capsule(m["capsule_id"], m["version"], "bad release")
        self.assertEqual(engine().run("t", "r", Sim()).outcome, "no_capsule")
        publish(manifest(version="2.0.0", expires_at="2020-01-01T00:00:00Z"))
        self.assertEqual(engine().run("t", "r2", Sim()).outcome, "no_capsule")

    def test_capsule_signed_by_untrusted_key_is_not_selected(self):
        evil_priv, _ = C.generate_keypair()
        publish(manifest(), key=evil_priv)
        self.assertEqual(engine().run("t", "r", Sim()).outcome, "no_capsule")

    def test_republishing_different_content_under_the_same_version_is_refused(self):
        publish(manifest())
        with self.assertRaises(ValueError):
            publish(manifest(preconditions=["checkpoint_ok", "extra"]))

    def test_action_type_the_adapter_does_not_support_is_not_selected(self):
        publish(manifest(actions=[{"type": "rm_rf", "idempotent": True}]))
        self.assertEqual(engine().run("t", "r", Sim()).outcome, "no_capsule")


class Approval(Base):
    def test_unknown_dependencies_wait_for_approval_then_resume(self):
        publish(manifest())
        a = Sim(impact={"criticality_score": 10, "blast_radius_count": 1, "unknown_dependencies": True})
        e = engine()
        r = e.run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "awaiting_approval")
        self.assertEqual(a.calls, [])
        self.assertTrue(store.approve(r.recovery_id, "keerthi"))
        self.assertFalse(store.approve(r.recovery_id, "keerthi"))
        out = e.resume(r.recovery_id, a)
        self.assertEqual(out.outcome, "committed")
        self.assertEqual(store.get_recovery(r.recovery_id)["approved_by"], "keerthi")

    def test_blast_radius_above_envelope_and_human_tier_and_autonomy_tier_all_require_approval(self):
        publish(manifest())
        big = Sim(impact={"criticality_score": 10, "blast_radius_count": 9, "unknown_dependencies": False})
        self.assertEqual(engine().run("t", "r1", big).outcome, "awaiting_approval")
        publish(manifest(version="1.1.0", approval_tier="human"))
        self.assertEqual(engine().run("t", "r2", Sim()).outcome, "awaiting_approval")

    def test_autonomy_tier_above_policy_requires_approval(self):
        publish(manifest(risk_envelope={"max_blast_radius": 2, "autonomy_tier": 3}))
        self.assertEqual(engine(autonomy_tier=1).run("t", "r", Sim()).outcome, "awaiting_approval")

    def test_approved_recovery_is_dropped_if_the_capsule_was_revoked_meanwhile(self):
        m = publish(manifest(approval_tier="human"))
        e = engine()
        r = e.run("t", "r", Sim())
        store.approve(r.recovery_id, "x")
        store.revoke_capsule(m["capsule_id"], m["version"], "withdrawn")
        self.assertEqual(e.resume(r.recovery_id, Sim()).outcome, "aborted")


class ResumeRevalidation(Base):
    """An approval is permission for the situation the operator saw. Resume repeats every safety check against the situation now
    (audit register P0-10, 11, 12; GCRF-02, 03, 04)."""

    def approved(self, m=None, adapter=None, **kw):
        m = publish(m or manifest(approval_tier="human", risk_envelope={"max_blast_radius": 1, "autonomy_tier": 1}))
        e = engine(**kw)
        r = e.run("t", "r", adapter or Sim())
        self.assertEqual(r.outcome, "awaiting_approval")
        self.assertTrue(store.approve(r.recovery_id, "operator"))
        return e, r.recovery_id, m

    def refused(self, e, rid, adapter, why):
        res = e.resume(rid, adapter)
        self.assertEqual(res.outcome, "aborted", res.reason)
        self.assertIn(why, res.reason)
        self.assertEqual(store.get_recovery(rid)["state"], "aborted")
        self.assertEqual(adapter.calls, [], "no action may run when the approval is refused")

    def test_unchanged_situation_still_runs_the_approved_repair(self):
        e, rid, _ = self.approved()
        a = Sim()
        self.assertEqual(e.resume(rid, a).outcome, "committed")
        self.assertEqual(a.calls, ["stage_config", "restart_service"])

    def test_a_different_diagnosis_voids_the_approval(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(classification="misconfiguration"), "diagnosis changed")

    def test_compromise_found_after_approval_is_never_repaired(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(classification="tampering"), "diagnosis changed")

    def test_the_causal_pattern_must_still_be_present(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(signals=("something_else",)), "causal pattern")

    def test_blast_radius_that_grew_voids_the_approval(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(impact={"criticality_score": 10, "blast_radius_count": 2, "unknown_dependencies": False}), "blast radius grew")

    def test_blast_radius_the_operator_approved_is_allowed(self):
        big = {"criticality_score": 10, "blast_radius_count": 5, "unknown_dependencies": False}
        e, rid, _ = self.approved(adapter=Sim(impact=big))
        self.assertEqual(e.resume(rid, Sim(impact=big)).outcome, "committed")

    def test_new_unknown_dependencies_void_the_approval(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(impact={"criticality_score": 10, "blast_radius_count": 1, "unknown_dependencies": True}), "unknown dependencies")

    def test_criticality_that_grew_voids_the_approval(self):
        e, rid, _ = self.approved()
        self.refused(e, rid, Sim(impact={"criticality_score": 90, "blast_radius_count": 1, "unknown_dependencies": False}), "criticality grew")

    def test_a_signer_removed_from_trust_voids_the_approval(self):
        e, rid, _ = self.approved()
        e.trust = {}                                        # the signer was withdrawn after approval
        self.refused(e, rid, Sim(), "signature no longer verifies")

    def test_unreadable_trust_file_fails_closed(self):
        from unittest import mock
        e, rid, _ = self.approved()
        e._pinned_trust = False                             # production: trust is re-read from disk on resume
        with mock.patch.object(C, "load_trust", side_effect=OSError("no such file")):
            self.refused(e, rid, Sim(), "trust could not be loaded")

    def test_fresh_trust_from_disk_is_the_one_used(self):
        from unittest import mock
        e, rid, _ = self.approved()
        e._pinned_trust = False
        with mock.patch.object(C, "load_trust", return_value={}):          # disk says: signer no longer trusted
            self.refused(e, rid, Sim(), "signature no longer verifies")

    def test_capsule_bytes_changed_after_approval(self):
        e, rid, _ = self.approved()
        sql("UPDATE gcrf_capsules SET manifest = jsonb_set(manifest, '{recovery_budget,cooldown_seconds}', '5')")
        self.refused(e, rid, Sim(), "differs from the one that was approved")

    def test_an_old_approval_without_a_recorded_digest_is_not_used(self):
        e, rid, _ = self.approved()
        sql("UPDATE gcrf_recoveries SET fingerprint = fingerprint - 'capsule_sha256'")
        self.refused(e, rid, Sim(), "differs from the one that was approved")

    def test_capsule_that_expired_meanwhile(self):
        import time
        from datetime import datetime, timedelta, timezone
        soon = (datetime.now(timezone.utc) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        e, rid, _ = self.approved(manifest(approval_tier="human", risk_envelope={"max_blast_radius": 1, "autonomy_tier": 1}, expires_at=soon))
        time.sleep(3)
        self.refused(e, rid, Sim(), "expired")

    def test_governor_limits_apply_at_resume_too(self):
        e, rid, _ = self.approved()
        e.limits = governor.Limits(global_per_hour=100, tenant_per_hour=0, breaker_failures=3, breaker_open_s=900)
        self.refused(e, rid, Sim(), "governor limits")


class AntiAbuse(Base):
    def _age(self, seconds):
        sql("UPDATE gcrf_recoveries SET started_at = started_at - make_interval(secs => %s)", float(seconds))

    def test_cooldown_blocks_a_second_repair(self):
        publish(manifest())
        e = engine()
        self.assertEqual(e.run("t", "r", Sim()).outcome, "committed")
        res = e.run("t", "r", Sim())
        self.assertEqual((res.outcome, res.reason), ("denied", "cooldown"))
        self._age(101)
        self.assertEqual(e.run("t", "r", Sim()).outcome, "committed")

    def test_backoff_doubles_after_each_failure_and_attempts_are_capped(self):
        publish(manifest())
        e = engine()
        bad = lambda: Sim(fail_action="stage_config")
        self.assertEqual(e.run("t", "r", bad()).outcome, "rolled_back")          # failure 1
        self._age(101)
        self.assertEqual(e.run("t", "r", bad()).outcome, "denied")                # cooldown is now 200 s, not 100 s
        self._age(100)
        self.assertEqual(e.run("t", "r", bad()).outcome, "rolled_back")          # failure 2
        self._age(1000)
        res = e.run("t", "r", Sim())
        self.assertEqual(res.outcome, "escalated")                                # max_attempts (2) reached
        self.assertEqual(e.run("t", "r", Sim()).outcome, "denied")                # reported once, then quiet
        self.assertEqual(sql("SELECT count(*) AS n FROM gcrf_recoveries WHERE state = 'escalated'")[0]["n"], 1)

    def test_operator_clear_resets_the_failure_streak(self):
        publish(manifest())
        e = engine()
        for _ in range(2):
            e.run("t", "r", Sim(fail_action="stage_config"))
            self._age(2000)
        self.assertEqual(e.run("t", "r", Sim()).outcome, "escalated")
        store.clear_failures("r")
        self._age(30000)
        self.assertEqual(e.run("t", "r", Sim()).outcome, "committed")

    def test_circuit_breaker_opens_after_repeated_failures_across_resources_then_half_opens(self):
        publish(manifest(recovery_budget={"max_attempts": 5, "cooldown_seconds": 1, "lease_ttl_seconds": 60}))
        e = engine()
        for i in range(3):
            self.assertEqual(e.run("t", "res%d" % i, Sim(fail_action="stage_config")).outcome, "rolled_back")
        res = e.run("t", "res9", Sim())
        self.assertEqual((res.outcome, res.reason), ("denied", "circuit_open"))
        sql("UPDATE gcrf_breakers SET opened_at = now() - interval '1 hour'")
        self.assertEqual(e.run("t", "res9", Sim()).outcome, "committed")           # half-open probe succeeds -> closes
        self.assertEqual(store.breaker("gcrf.sim.recover")["state"], "closed")

    def test_hourly_budgets_global_and_per_tenant(self):
        publish(manifest(recovery_budget={"max_attempts": 5, "cooldown_seconds": 1, "lease_ttl_seconds": 60}))
        e = engine(limits=governor.Limits(global_per_hour=3, tenant_per_hour=2, breaker_failures=9, breaker_open_s=1))
        self.assertEqual(e.run("a", "r1", Sim()).outcome, "committed")
        self.assertEqual(e.run("a", "r2", Sim()).outcome, "committed")
        res = e.run("a", "r3", Sim())
        self.assertEqual((res.outcome, res.reason), ("denied", "budget"))          # tenant a is out
        self.assertEqual(e.run("b", "r4", Sim()).outcome, "committed")             # tenant b is not
        self.assertEqual(e.run("c", "r5", Sim()).reason, "budget")                  # global is out

    def test_simulated_recoveries_do_not_spend_the_budget_but_do_cool_down(self):
        publish(manifest())
        e = engine(simulate=True)
        self.assertEqual(e.run("t", "r", Sim()).outcome, "simulated")
        self.assertEqual(e.run("t", "r", Sim()).reason, "cooldown")
        self.assertEqual(store.count_recent(None), 0)

    def test_crashed_controller_leaves_an_interrupted_record(self):
        publish(manifest())
        rid = store.new_recovery("t", "r", manifest(), {}, False, state="running")
        self._age(1000)
        self.assertEqual(engine().reconcile(300), 1)
        self.assertEqual(store.get_recovery(rid)["state"], "interrupted")


class KillSwitches(Base):
    """WI-GC-05: a switch forces observation only; unreadable means refuse; one thrown mid-run stops the action."""
    def setUp(self):
        super().setUp()
        import tempfile
        self.kd = tempfile.mkdtemp()
        self._old = os.environ.get("GCRF_KILL_DIR")
        os.environ["GCRF_KILL_DIR"] = self.kd

    def tearDown(self):
        if self._old is None:
            os.environ.pop("GCRF_KILL_DIR", None)
        else:
            os.environ["GCRF_KILL_DIR"] = self._old

    def _touch(self, name):
        open(os.path.join(self.kd, name), "w").close()

    def _run(self, tenant="t", resource="svc:agent"):
        publish(manifest())
        a = Sim()
        return a, engine().run(tenant, resource, a)

    def test_no_switch_means_the_repair_runs(self):
        a, r = self._run()
        self.assertEqual(r.outcome, "committed")

    def test_global_tenant_and_resource_switches_each_force_simulation(self):
        for name in ("all", "tenant.t", "resource.svc_agent"):
            Base.setUp(self)                      # fresh database: the cooldown from the previous attempt must not apply
            for f in os.listdir(self.kd):
                os.remove(os.path.join(self.kd, f))
            self._touch(name)
            a, r = self._run()
            self.assertEqual(r.outcome, "simulated", name)
            self.assertEqual(a.calls, [], name)
            self.assertTrue(store.get_recovery(r.recovery_id)["simulated"], name)

    def test_a_switch_for_another_tenant_or_resource_does_not_block(self):
        self._touch("tenant.other")
        self._touch("resource.svc_other")
        a, r = self._run()
        self.assertEqual(r.outcome, "committed")

    def test_unreadable_switch_directory_refuses_to_act(self):
        os.environ["GCRF_KILL_DIR"] = os.path.join(self.kd, "not_a_dir")
        open(os.environ["GCRF_KILL_DIR"], "w").close()           # a file where the directory should be
        a, r = self._run()
        self.assertEqual(r.outcome, "simulated")
        self.assertEqual(a.calls, [])

    def test_a_switch_thrown_after_the_lease_stops_the_action(self):
        publish(manifest())
        a = Sim()
        orig = a.checkpoint
        a.checkpoint = lambda res: (self._touch("all"), orig(res))[1]     # the operator throws the switch during stage 5
        r = engine().run("t", "svc:agent", a)
        self.assertEqual(r.outcome, "simulated")
        self.assertEqual(a.calls, [])


class Preview(Base):
    """WI-GC-07: the operator preview is read-only and shows evidence, impact, actions, rollback and verification."""
    def test_preview_of_a_simulated_recovery_and_of_one_waiting_for_a_human(self):
        from gcrf import preview as PV
        publish(manifest())
        r = engine(simulate=True).run("t", "svc:agent", Sim(impact={"criticality_score": 80, "blast_radius_count": 1, "unknown_dependencies": True}))
        before = (sql("SELECT count(*) AS n FROM gcrf_recoveries")[0]["n"], sql("SELECT count(*) AS n FROM gcrf_leases")[0]["n"])
        with G.connect(DSN) as c:
            p = PV.preview(c, r.recovery_id)
        after = (sql("SELECT count(*) AS n FROM gcrf_recoveries")[0]["n"], sql("SELECT count(*) AS n FROM gcrf_leases")[0]["n"])
        self.assertEqual(before, after)                                   # writes nothing
        self.assertEqual(p["evidence"]["diagnosis"]["classification"], "benign_failure")
        self.assertEqual(p["impact"]["criticality_score"], 80)
        self.assertEqual([a["type"] for a in p["actions"]], ["stage_config", "restart_service"])
        self.assertEqual(p["verification"], ["probe_ok", "heartbeat_fresh"])
        self.assertEqual(p["rollback"], "restore_previous_config")
        self.assertTrue(any("unknown dependencies" in n for n in p["approval_needed"]))
        self.assertTrue(any("no owner" in g for g in p["gaps"]))
        self.assertTrue(any("no registered executor" in g for g in p["gaps"]))      # the sim component has none: said, not hidden
        text = PV.render(p)
        self.assertIn("A human must approve because", text)
        self.assertIn("restore_previous_config", text)

    def test_preview_of_an_unknown_recovery_is_refused(self):
        from gcrf import preview as PV
        with G.connect(DSN) as c:
            with self.assertRaises(PV.PreviewError):
                PV.preview(c, "00000000-0000-0000-0000-000000000000")


class FakeProbe:
    def __init__(self):
        self.lag, self.committed, self.members, self.crit_lag, self.down = 0, {0: 100}, 1, 0, False

    def read(self, group, topic):
        if self.down:
            raise ProbeError("broker unreachable")
        return {"lag": self.crit_lag if group == "crit" else self.lag, "committed": dict(self.committed), "members": self.members}


class LagAdapter(Base):
    def make(self, probe, **kw):
        return ConsumerLagAdapter(probe, "grp", "topic", "crit", "ctopic", lag_threshold=1000, sustain=3, **kw)

    def test_burst_is_not_a_failure_sustained_lag_is(self):
        p, a = FakeProbe(), None
        a = self.make(p)
        p.lag = 5000
        self.assertFalse(a.observe("r")["diverged"])
        self.assertFalse(a.observe("r")["diverged"])
        p.lag = 10
        self.assertFalse(a.observe("r")["diverged"])          # recovered: the streak resets
        p.lag = 5000
        for _ in range(2):
            self.assertFalse(a.observe("r")["diverged"])
        self.assertTrue(a.observe("r")["diverged"])

    def test_diagnosis_signals_and_capsule_selection_for_a_stalled_consumer(self):
        m = json_capsule()
        publish(m)
        p = FakeProbe()
        p.lag = 5000
        a = self.make(p)
        for _ in range(3):
            obs = a.observe("r")
        d = a.diagnose("r", obs)
        self.assertEqual(d.signals, {"consumer_lag_high", "consumer_stalled"})   # committed offset did not move
        sel = engine().select_capsule(a, "r", obs, d)
        # WI-GC-02: restart_consumer has no executor, so the adapter no longer advertises it and the capsule is never selected
        self.assertIsNone(sel)

    def test_critical_lane_lag_blocks_the_repair(self):
        p = FakeProbe()
        p.lag, p.crit_lag = 5000, 9000
        a = self.make(p)
        for _ in range(3):
            obs = a.observe("r")
        self.assertFalse(a.precondition("critical_lane_unaffected", "r", obs, a.diagnose("r", obs)))

    def test_broker_unreachable_is_not_reported_as_divergence(self):
        p = FakeProbe()
        p.down = True
        o = self.make(p).observe("r")
        self.assertFalse(o["diverged"])
        self.assertIn("probe_error", o)

    def test_a_capsule_whose_action_has_no_executor_is_not_run_and_changes_nothing(self):
        publish(json_capsule())
        p = FakeProbe()
        p.lag = 5000
        a = self.make(p)
        for _ in range(3):
            a.observe("r")
        r = engine().run("t", "consumer:grp:topic", a)
        self.assertEqual(r.outcome, "no_capsule")      # nothing was selected, so nothing ran; the operator is told

    def test_witnesses_distinguish_recovery_from_an_offset_gap(self):
        p = FakeProbe()
        a = self.make(p)
        ctx = type("X", (), {"checkpoint": {"committed": {"0": 100}}})()
        p.committed = {0: 120}
        self.assertTrue(a.witness("no_offset_gap", ctx).ok)
        p.committed = {0: 50}
        self.assertFalse(a.witness("no_offset_gap", ctx).ok)
        p.members = 0
        self.assertFalse(a.witness("consumer_group_active", ctx).ok)


def json_capsule():
    import json
    m = json.load(open(os.path.join(ROOT, "gcrf", "capsules", "pipeline_consumer_lag.json")))
    m["signer"] = "test-signer"
    return m


if __name__ == "__main__":
    unittest.main()
