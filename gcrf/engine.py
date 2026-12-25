"""The eight-stage GCRF recovery transaction (blueprint 9.2).

 1 observe divergence   2 causal diagnosis   3 counterfactual impact   4 signed capsule selection
 5 lease + checkpoint   6 staged repair      7 independent proof       8 commit or compensate

Safety rules enforced here, not left to adapters:
  * Capsule signatures are verified again at selection; revoked, expired, out-of-scope capsules never run.
  * Tampering / compromise is never "healed": isolate, preserve evidence, escalate.
  * Unknown dependencies, a blast radius above the capsule's envelope, a higher autonomy tier than policy, or
    a 'human' approval tier stop at awaiting_approval.
  * Every mutating step re-checks the repair lease and its fencing token; a lost lease aborts without acting.
  * A repair is committed only if EVERY verification predicate passes, the required number of independent
    witness sources agree, and not all of them are self-reported. Otherwise: roll back; if rollback fails, isolate.
  * With autonomous actions disabled (the default) stages 1-5 run for real and 6-8 are only planned: nothing mutates.
"""
import logging
import os
import socket
import uuid
from dataclasses import dataclass, field

from . import capsule as C
from . import governor, killswitch, store

log = logging.getLogger("gcrf")
BAD_CLASSES = ("tampering", "compromise")
SELF_SOURCES = ("endpoint_self", "self")


class LeaseLost(Exception):
    pass


@dataclass
class Diagnosis:
    classification: str = "unknown"
    signals: set = field(default_factory=set)
    confidence: float = 0.0
    detail: dict = field(default_factory=dict)


@dataclass
class Witness:
    name: str
    ok: bool
    source: str                       # endpoint_self | functional | control_plane | operator
    detail: dict = field(default_factory=dict)


@dataclass
class Ctx:
    recovery_id: str
    tenant: str
    resource: str
    capsule: dict
    holder: str
    token: int
    obs: dict
    diag: Diagnosis
    checkpoint: dict = field(default_factory=dict)

    def fence(self):
        if not store.lease_valid(self.resource, self.holder, self.token):
            raise LeaseLost(self.resource)

    def command_id(self, i):
        return "%s:%d" % (self.recovery_id, i)       # stable, so a replayed action is recognisably the same command


class Adapter:
    """Platform adapter. Declares which action types it can perform; capsules only name them."""
    component = ""
    isolation_requires_approval = False    # an adapter whose isolation is a real action sets this: the engine then proposes and waits for a human

    def supported_actions(self):
        return set()

    def scope_matches(self, scope, resource):
        return True

    def observe(self, resource):
        return {"diverged": False}

    def diagnose(self, resource, obs):
        return Diagnosis()

    def impact(self, resource):
        return {"criticality_score": 0, "blast_radius_count": 1, "unknown_dependencies": False}

    def precondition(self, name, resource, obs, diag):
        return False

    def checkpoint(self, resource):
        return {}

    def run_action(self, action, ctx, index):
        raise NotImplementedError

    def witness(self, name, ctx):
        return Witness(name, False, "control_plane", {"error": "not implemented"})

    def rollback(self, ctx):
        return False

    def isolate(self, ctx):
        return False


@dataclass
class Result:
    outcome: str
    recovery_id: str = ""
    reason: str = ""


def _vkey(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def actions_enabled():
    """GCRF's own switch. The old GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED is ignored on purpose: it was shared with the retired
    causal-engine action path, so one setting armed both. Unset, empty or anything else means simulation."""
    return os.environ.get("GCRF_ACTIONS_ENABLED", "false").strip().lower() in ("1", "true", "yes")


class Engine:
    def __init__(self, trust=None, limits=None, simulate=None, autonomy_tier=None, holder=None, isolation_approval=None):
        self._pinned_trust = trust is not None            # a caller-supplied trust map is used as given; otherwise it is re-read from disk on resume
        self.trust = C.load_trust() if trust is None else trust
        self.limits = limits or governor.Limits()
        self.simulate = (not actions_enabled()) if simulate is None else simulate
        self.autonomy_tier = int(os.environ.get("GCRF_AUTONOMY_TIER", 1)) if autonomy_tier is None else autonomy_tier
        self.holder = holder or "%s-%s" % (socket.gethostname(), uuid.uuid4().hex[:8])
        # a machine is isolated only after a human approves (GCRF_ISOLATION_APPROVAL=off is the explicit opt-out)
        self.isolation_approval = (os.environ.get("GCRF_ISOLATION_APPROVAL", "required").strip().lower() != "off") if isolation_approval is None else isolation_approval

    def _sim(self, tenant, resource):
        """True when nothing may be sent: simulation is configured, or a kill switch (global, tenant, resource) is on or unreadable."""
        if self.simulate:
            return True
        hit, why = killswitch.blocked(tenant, resource)
        if hit:
            log.critical("GCRF: %s: observation only for %s", why, resource)
        return hit

    # ---- stage 4 ------------------------------------------------------------------------------------
    def select_capsule(self, adapter, resource, obs, diag):
        for row in sorted(store.active_capsules(adapter.component), key=lambda r: _vkey(r["manifest"].get("version")), reverse=True):
            m = row["manifest"]                       # newest signed version first
            try:
                C.validate(m)
                if C.digest(m) != row["manifest_sha256"] or not C.verify(m, row["signatures"], self.trust):
                    log.error("capsule %s %s failed signature verification: skipped", m.get("capsule_id"), m.get("version"))
                    continue
                if C.is_expired(m) or not adapter.scope_matches(m["scope"], resource):
                    continue
            except C.CapsuleError as e:
                log.error("capsule %s invalid: %s", m.get("capsule_id"), e)
                continue
            if diag.classification not in m["scope"].get("classifications", ["benign_failure", "misconfiguration"]):
                continue
            if not set(m["causal_signature"]) <= set(diag.signals):
                continue
            if not {a["type"] for a in m["actions"]} <= adapter.supported_actions():
                continue
            if not all(adapter.precondition(p, resource, obs, diag) for p in m["preconditions"]):
                continue
            return m
        return None

    def _escalate(self, tenant, resource, capsule, fingerprint, state, reason):
        if store.recent_state(resource, (state,), 21600):
            return None                                # already reported: do not flood the log every poll
        log.critical("GCRF escalation for %s: %s", resource, reason)
        rid = store.new_recovery(tenant, resource, capsule, fingerprint, self._sim(tenant, resource), state=state, reason=reason)
        store.finish(rid, state, reason)
        return rid

    # ---- the transaction ------------------------------------------------------------------------------
    def run(self, tenant, resource, adapter):
        obs = adapter.observe(resource)
        if not obs.get("diverged"):
            return Result("healthy")
        diag = adapter.diagnose(resource, obs)
        imp = adapter.impact(resource)
        fp = {"observation": obs, "diagnosis": {"classification": diag.classification, "signals": sorted(diag.signals),
                                                "confidence": diag.confidence, "detail": diag.detail}, "impact": imp}
        m = self.select_capsule(adapter, resource, obs, diag)

        if m is None:
            if diag.classification in BAD_CLASSES:
                return self._isolate_only(tenant, resource, adapter, diag, obs, fp)
            rid = self._escalate(tenant, resource, None, fp, "no_capsule",
                                 "no signed capsule matches this causal pattern (%s)" % ",".join(sorted(diag.signals)))
            return Result("no_capsule", rid or "", "no matching capsule")

        fp["capsule_sha256"] = C.digest(m)               # the approval is for THIS manifest; resume refuses a different one
        ok, why = governor.admit(tenant, resource, m, self.limits)
        if not ok:
            if why == "escalate":
                rid = self._escalate(tenant, resource, m, fp, "escalated",
                                     "maximum consecutive failed repairs reached: manual intervention needed")
                return Result("escalated", rid, why) if rid else Result("denied", "", "already_escalated")
            return Result("denied", "", why)

        env = m.get("risk_envelope", {})
        needs = []
        if imp.get("unknown_dependencies"):
            needs.append("unknown dependencies")
        if imp.get("blast_radius_count", 0) > env.get("max_blast_radius", 1):
            needs.append("blast radius %s exceeds capsule envelope %s" % (imp.get("blast_radius_count"), env.get("max_blast_radius", 1)))
        if env.get("autonomy_tier", 1) > self.autonomy_tier:
            needs.append("capsule autonomy tier %s above policy tier %s" % (env.get("autonomy_tier", 1), self.autonomy_tier))
        if m["approval_tier"] == "human":
            needs.append("capsule requires human approval")
        rid = store.new_recovery(tenant, resource, m, fp, self._sim(tenant, resource))
        store.log_stage(rid, 1, "observe", True, {"observation": obs})
        store.log_stage(rid, 2, "diagnose", True, fp["diagnosis"])
        store.log_stage(rid, 3, "counterfactual_impact", not needs, {"impact": imp, "approval_needed": needs})
        store.log_stage(rid, 4, "capsule_selected", True, {"capsule": m["capsule_id"], "version": m["version"]})
        if needs:
            store.log_stage(rid, 3, "awaiting_approval", True, {"reasons": needs}, state="awaiting_approval")
            return Result("awaiting_approval", rid, "; ".join(needs))
        return self._execute(rid, tenant, resource, adapter, m, obs, diag)

    def _fresh_trust(self):
        """Signer trust as it is NOW (an approval can outlive a revoked signer). None when it cannot be read: fail closed."""
        if self._pinned_trust:
            return self.trust
        try:
            return C.load_trust()
        except Exception as e:                       # unreadable or missing trust file: never fall back to the startup copy
            log.error("GCRF resume: signer trust could not be loaded (%s)", e)
            return None

    def resume(self, rid, adapter):
        """Continue a recovery an operator approved. An approval is permission for the situation the operator saw, so everything the first
        run checked is checked again against the situation now, and against what was approved: the same capsule bytes, a signature that
        verifies under CURRENT trust, the same diagnosis, no greater impact, and the governor's limits. Any doubt ends the recovery (aborted)."""
        rec = store.get_recovery(rid)
        if not rec or rec["state"] != "approved":
            return Result("not_approved", rid)

        def stop(reason):
            log.warning("GCRF resume of %s refused: %s", rid, reason)
            store.finish(rid, "aborted", reason)
            return Result("aborted", rid, reason)

        resource, tenant = rec["resource"], rec["tenant_id"]
        row = next((r for r in store.active_capsules() if r["manifest"]["capsule_id"] == rec["capsule_id"]
                    and r["manifest"]["version"] == rec["capsule_version"]), None)
        if row is None:
            return stop("capsule was revoked before approval was used")
        m, fp = row["manifest"], (rec["fingerprint"] or {})
        trust = self._fresh_trust()
        if trust is None:
            return stop("signer trust could not be loaded: the approval is not used")
        try:
            C.validate(m)
            digest = C.digest(m)
            if digest != row["manifest_sha256"] or not fp.get("capsule_sha256") or digest != fp["capsule_sha256"]:
                return stop("capsule differs from the one that was approved")
            if not C.verify(m, row["signatures"], trust):
                return stop("capsule signature no longer verifies under the current signer trust")
            if C.is_expired(m):
                return stop("capsule expired before the approval was used")
        except C.CapsuleError as e:
            return stop("capsule invalid: %s" % e)

        obs = adapter.observe(resource)
        if not obs.get("diverged"):
            return stop("divergence resolved before the approved repair started")
        diag = adapter.diagnose(resource, obs)                       # the diagnosis NOW, not the one stored at approval time
        approved = (fp.get("diagnosis") or {}).get("classification")
        if diag.classification != approved:
            return stop("diagnosis changed from %s to %s: the approval no longer applies" % (approved, diag.classification))
        if diag.classification in BAD_CLASSES:
            return stop("tampering or compromise: no repair on an approval")
        if not adapter.scope_matches(m["scope"], resource):
            return stop("capsule scope no longer matches the resource")
        if diag.classification not in m["scope"].get("classifications", ["benign_failure", "misconfiguration"]):
            return stop("capsule scope does not cover the diagnosis")
        if not set(m["causal_signature"]) <= set(diag.signals):
            return stop("the causal pattern the capsule was approved for is no longer present")
        if not {a["type"] for a in m["actions"]} <= adapter.supported_actions():
            return stop("the adapter no longer supports every action of the capsule")
        if not all(adapter.precondition(p, resource, obs, diag) for p in m["preconditions"]):
            return stop("a capsule precondition no longer holds")

        imp, was = adapter.impact(resource), (fp.get("impact") or {})
        env = m.get("risk_envelope", {})
        if imp.get("unknown_dependencies") and not was.get("unknown_dependencies"):
            return stop("unknown dependencies appeared after the approval")
        if imp.get("blast_radius_count", 0) > was.get("blast_radius_count", env.get("max_blast_radius", 1)):
            return stop("blast radius grew from %s to %s after the approval" % (was.get("blast_radius_count"), imp.get("blast_radius_count")))
        if imp.get("criticality_score", 0) > was.get("criticality_score", imp.get("criticality_score", 0)):
            return stop("criticality grew after the approval")

        ok, why = governor.admit(tenant, resource, m, self.limits)
        if not ok:
            return stop("governor limits now refuse the repair (%s)" % why)
        return self._execute(rid, tenant, resource, adapter, m, obs, diag)

    def _isolate_only(self, tenant, resource, adapter, diag, obs, fp):
        if store.recent_state(resource, ("simulated", "isolated"), 900):
            return Result("denied", "", "cooldown")
        if self.isolation_approval and not self._sim(tenant, resource) and getattr(adapter, "isolation_requires_approval", False):
            return self._propose_isolation(tenant, resource, adapter, diag, fp)
        token = store.acquire_lease(resource, self.holder, 60)
        if token is None:
            return Result("lease_busy")
        rid = store.new_recovery(tenant, resource, None, fp, self._sim(tenant, resource), reason="tampering or compromise: do not restore untrusted state")
        ctx = Ctx(rid, tenant, resource, {"capsule_id": None}, self.holder, token, obs, diag)
        try:
            store.log_stage(rid, 2, "diagnose", False, fp["diagnosis"], token=token)
            if self._sim(tenant, resource):          # checked again right before acting: a switch thrown meanwhile stops this
                store.log_stage(rid, 8, "would_isolate", True, {"note": "simulation: no action taken"})
                store.finish(rid, "simulated", "would isolate and preserve evidence")
                log.critical("GCRF (simulation) would isolate %s: %s", resource, diag.classification)
                return Result("simulated", rid, "would isolate")
            try:
                ok = bool(adapter.isolate(ctx))
                err = ""
            except LeaseLost:
                raise
            except Exception as e:
                ok, err = False, str(e)
            store.log_stage(rid, 8, "isolate", ok, {"evidence_preserved": ok, "error": err})
            if not ok:
                store.finish(rid, "escalated", "tampering/compromise: isolation FAILED, nothing restored, escalate to a human. " + err)
                log.critical("GCRF could NOT isolate %s (%s): escalate to a human %s", resource, diag.classification, err)
                return Result("escalated", rid, "isolation failed")
            store.finish(rid, "isolated", "tampering/compromise: isolated, evidence preserved, escalated")
            log.critical("GCRF isolated %s (%s): escalate to a human", resource, diag.classification)
            return Result("isolated", rid, diag.classification)
        finally:
            store.release_lease(resource, self.holder, token)

    def _propose_isolation(self, tenant, resource, adapter, diag, fp):
        from . import isolation_desk as D
        try:
            pid, created = D.propose(adapter.tenant, adapter.endpoint, "gcrf-engine", "tampering or compromise: %s" % diag.classification, "engine",
                                     evidence={"diagnosis": fp["diagnosis"], "observation": fp["observation"]})
        except D.DeskError as e:
            return Result("denied", "", str(e))
        if not created:
            return Result("awaiting_approval", "", "isolation already proposed (%s)" % pid)
        rid = store.new_recovery(tenant, resource, None, fp, False, state="awaiting_approval",
                                 reason="tampering or compromise: isolation proposed, waiting for an operator's approval")
        store.log_stage(rid, 8, "isolation_proposed", True, {"proposal_id": pid})
        log.critical("GCRF: %s looks compromised (%s): isolation proposed (%s), waiting for an operator", resource, diag.classification, pid)
        return Result("awaiting_approval", rid, "isolation needs an operator's approval: proposal %s" % pid)

    def _execute(self, rid, tenant, resource, adapter, m, obs, diag):
        ttl = m["recovery_budget"]["lease_ttl_seconds"]
        token = store.acquire_lease(resource, self.holder, ttl)
        if token is None:
            store.finish(rid, "aborted", "another controller holds the repair lease")
            return Result("lease_busy", rid)
        ctx = Ctx(rid, tenant, resource, m, self.holder, token, obs, diag)
        committed = False
        sim = self.simulate
        try:
            ctx.checkpoint = adapter.checkpoint(resource)
            store.log_stage(rid, 5, "lease_and_checkpoint", True, {"fencing_token": token, "checkpoint": ctx.checkpoint},
                            state="running", token=token)
            sim = self._sim(tenant, resource)         # checked again right before acting: a switch thrown meanwhile stops this
            if sim:
                store.log_stage(rid, 6, "planned_repair", True, {"actions": [a["type"] for a in m["actions"]],
                                                                 "command_ids": [ctx.command_id(i) for i in range(len(m["actions"]))],
                                                                 "verification": m["verification"], "note": "simulation: nothing executed"})
                store.finish(rid, "simulated", "simulation mode: repair planned, nothing executed")
                log.warning("GCRF (simulation) planned %s on %s", m["capsule_id"], resource)
                return Result("simulated", rid)
            try:
                for i, a in enumerate(m["actions"]):
                    ctx.fence()
                    res = adapter.run_action(a, ctx, i)
                    store.log_stage(rid, 6, "action:" + a["type"], True, {"command_id": ctx.command_id(i), "result": res})
                ws = self._prove(ctx, adapter, m)
                good, why = self._quorum(m, ws)
                store.log_stage(rid, 7, "independent_proof", good, {"witnesses": [w.__dict__ for w in ws], "verdict": why})
                if not good:
                    raise RuntimeError("proof failed: " + why)
                ctx.fence()
                committed = True
                store.finish(rid, "committed", "all verification predicates passed")
                log.warning("GCRF committed %s on %s", m["capsule_id"], resource)
                return Result("committed", rid)
            except LeaseLost:
                store.log_stage(rid, 8, "lease_lost", False, {"note": "another controller took over: no further action, no rollback"})
                store.finish(rid, "aborted", "repair lease lost")
                return Result("aborted", rid, "lease lost")
            except Exception as e:
                return self._compensate(rid, adapter, ctx, str(e))
        finally:
            store.release_lease(resource, self.holder, token)
            governor.record_outcome(m["capsule_id"], committed, self.limits) if not sim else None

    def _prove(self, ctx, adapter, m):
        out = []
        for name in m["verification"]:
            ctx.fence()
            try:
                out.append(adapter.witness(name, ctx))
            except Exception as e:
                out.append(Witness(name, False, "control_plane", {"error": str(e)}))
        return out

    @staticmethod
    def _quorum(m, ws):
        bad = [w.name for w in ws if not w.ok]
        if bad:
            return False, "failed: " + ",".join(bad)
        sources = {w.source for w in ws}
        if sources <= set(SELF_SOURCES):
            return False, "only self-reported evidence: an endpoint cannot vouch for itself"
        if len(sources) < m.get("min_independent_witnesses", 2):
            return False, "only %d independent witness source(s), %d required" % (len(sources), m.get("min_independent_witnesses", 2))
        return True, "all predicates passed with %d independent sources" % len(sources)

    def _compensate(self, rid, adapter, ctx, why):
        try:
            ctx.fence()
            ok = adapter.rollback(ctx)
        except LeaseLost:
            store.log_stage(rid, 8, "lease_lost", False, {})
            store.finish(rid, "aborted", "repair lease lost during compensation")
            return Result("aborted", rid, "lease lost")
        except Exception as e:
            ok = False
            why += "; rollback error: %s" % e
        store.log_stage(rid, 8, "rollback", ok, {"reason": why})
        if ok:
            store.finish(rid, "rolled_back", why)
            log.error("GCRF rolled back %s: %s", ctx.resource, why)
            return Result("rolled_back", rid, why)
        try:
            iso = bool(adapter.isolate(ctx))
        except Exception as e:
            iso = False
            why += "; isolate error: %s" % e
        store.log_stage(rid, 8, "isolate", iso, {"reason": "rollback failed: trust uncertain"})
        if not iso:
            store.finish(rid, "escalated", "rollback failed and isolation FAILED or is not available: escalate to a human. " + why)
            log.critical("GCRF could neither roll back nor isolate %s: escalate. %s", ctx.resource, why)
            return Result("escalated", rid, why)
        store.finish(rid, "isolated", "rollback failed, trust uncertain: isolated and escalated. " + why)
        log.critical("GCRF could not roll back %s: isolated, escalate. %s", ctx.resource, why)
        return Result("isolated", rid, why)

    def reconcile(self, older_than_s=300):
        """A controller that crashed mid-recovery leaves a non-terminal row. Mark it interrupted so the failure counts."""
        n = 0
        for r in store.interrupted_candidates(older_than_s):
            store.finish(str(r["recovery_id"]), "interrupted", "controller stopped during the recovery: state unknown, review")
            if r["capsule_id"]:
                governor.record_outcome(r["capsule_id"], False, self.limits)
            n += 1
        return n
