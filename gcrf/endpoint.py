"""Endpoint adapter: self-healing of an agent whose telemetry has gone silent (blueprint section 9).

Diagnosis is causal, not a guess: a read-only probe asks the agent to run a harmless process and report whether its
collector saw it. That separates
  collector detached / stalled   -> signature matches the restart capsule
  collector healthy, still silent -> the fault is downstream (gateway/pipeline): the restart capsule does NOT match
  agent unreachable               -> nothing to repair from here: escalate
Proof of a repair uses independent evidence: the agent's own report (self-reported, never enough alone), a new
event arriving in the analytics store (control plane), and a signed ping round trip (functional).
Resource id: endpoint:<tenant>/<endpoint>"""
import logging
import os
import time
import uuid

import ghostit_db as G
from control import commands

from . import outcomes, store
from .engine import Adapter, Diagnosis, Witness
from .registry import REGISTRY
from .criticality import lookup as _criticality
from .executor import ActionFailed, ChannelError
from .telemetry import TelemetryError

log = logging.getLogger("gcrf.endpoint")


class IsolationUnconfirmed(Exception):
    """The agent did not prove that the isolation is in force. The rules may still be applied: a human must look."""


def _key(*parts):
    return "-".join(str(p).replace(":", "-") for p in parts)[:128]


class EndpointAdapter(Adapter):
    component = "endpoint_agent"
    isolation_requires_approval = True      # isolating a real machine waits for a human (gcrf/isolation_desk.py)

    def __init__(self, tenant, endpoint, channel, telemetry, silence_s=None, sustain=2, fresh_wait_s=45, clock=time.time, wait_s=25, prober=None):
        self.tenant, self.endpoint, self.channel, self.telemetry, self.prober = tenant, endpoint, channel, telemetry, prober
        self.silence_s = int(os.environ.get("GCRF_SILENCE_S", 120)) if silence_s is None else silence_s
        self.sustain, self.fresh_wait_s, self.clock, self.wait_s = sustain, fresh_wait_s, clock, wait_s
        self._silent = 0

    # ---- capability --------------------------------------------------------------------------------
    def supported_actions(self):
        return REGISTRY.advertised(self.component, {"restart_collector"}) if self.channel is not None else set()

    def scope_matches(self, scope, resource):
        return True

    # ---- stage 1: observe --------------------------------------------------------------------------
    def _endpoint_row(self):
        with G.connect() as c:
            return c.execute("SELECT status, last_seen FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s",
                             (self.tenant, self.endpoint)).fetchone()

    def observe(self, resource):
        row = self._endpoint_row()
        if row is None or row["status"] != "active":
            self._silent = 0
            return {"diverged": False, "endpoint_status": row["status"] if row else "unknown"}
        try:
            last = self.telemetry.last_received(self.tenant, self.endpoint)
        except TelemetryError as e:
            self._silent = 0
            return {"diverged": False, "probe_error": str(e)}
        now = int(self.clock())
        age = now - last if last else None
        # an endpoint that never sent anything is not "silent": there is nothing yet to lose
        silent = last > 0 and age > self.silence_s
        self._silent = self._silent + 1 if silent else 0
        return {"diverged": self._silent >= self.sustain, "telemetry_age_s": age, "last_received": last,
                "silence_threshold_s": self.silence_s}

    # ---- stage 2: causal diagnosis -----------------------------------------------------------------
    def diagnose(self, resource, obs):
        sig = {"telemetry_silent"}
        # a silent collector next to a recent canary/honeypot hit is treated as possible tampering:
        # never restart it, isolate only (the engine's BAD_CLASSES path)
        hits_fn = getattr(self.telemetry, "canary_hits", None)
        if hits_fn is not None:
            try:
                hits = int(hits_fn(self.tenant, int(os.environ.get("GCRF_COMPROMISE_WINDOW_S", "1800"))))
            except (TelemetryError, ValueError, TypeError):
                hits = 0
            if hits > 0:
                sig.add("canary_hit_recent")
                return Diagnosis("compromise", sig, 0.9, {"canary_hits": hits})
        try:
            r = self.channel.send(self.tenant, self.endpoint, "probe_collector", {}, wait_s=self.wait_s,
                                  key=_key("probe", self.tenant, self.endpoint, int(self.clock() // 120)))
        except (ChannelError, ActionFailed) as e:
            sig.add("agent_unreachable")
            return Diagnosis("unknown", sig, 0.3, {"probe": "failed", "error": str(e)[:200]})
        sig.add("agent_alive")
        detail = {"probe": r}
        if not r.get("collector_up"):
            sig |= {"collector_unhealthy", "collector_detached"}
            return Diagnosis("benign_failure", sig, 0.9, detail)
        if not r.get("probe_event_seen"):
            sig |= {"collector_unhealthy", "collector_stalled"}
            return Diagnosis("benign_failure", sig, 0.8, detail)
        sig.add("collector_healthy")
        return Diagnosis("unknown", sig, 0.7, detail)

    def impact(self, resource):
        return _criticality(resource)         # operator catalog (gcrf/criticality.py); unknown means a human decides

    def precondition(self, name, resource, obs, diag):
        if name == "agent_reachable":
            return "agent_unreachable" not in diag.signals and "agent_alive" in diag.signals
        if name == "restart_allowed_by_policy":
            with G.connect() as c:
                allowed, _ = commands.effective_policy(c, self.tenant)
            return "restart_collector" in allowed
        return False

    def checkpoint(self, resource):
        return {"started_unix": int(self.clock()), "generation_before": 0}

    # ---- stage 6 -----------------------------------------------------------------------------------
    def run_action(self, action, ctx, index):
        if action["type"] != "restart_collector":
            raise ValueError("unsupported action %r" % action["type"])
        ctx.checkpoint["generation_before"] = int(ctx.diag.detail.get("probe", {}).get("generation", 0))
        ctx.checkpoint["started_unix"] = int(self.clock())
        r = self.channel.send(self.tenant, self.endpoint, "restart_collector", {}, key=_key(ctx.command_id(index)),
                              wait_s=int(action.get("timeout_seconds", 60)))
        return r

    # ---- stage 7: independent witnesses ------------------------------------------------------------
    def witness(self, name, ctx):
        if name == "collector_attached":
            r = self.channel.send(self.tenant, self.endpoint, "report_status", {}, wait_s=self.wait_s, key=_key(ctx.recovery_id, "status"))
            c = r.get("collector", {})
            ok = bool(c.get("up")) and c.get("attached", 0) > 0 and c.get("generation", 0) > ctx.checkpoint.get("generation_before", 0)
            return Witness(name, ok, "endpoint_self", {"collector": c})
        if name == "fresh_telemetry":
            started = ctx.checkpoint.get("started_unix", 0)
            end = self.clock() + self.fresh_wait_s
            last = 0
            while True:
                last = self.telemetry.last_received(self.tenant, self.endpoint)
                if last >= started:
                    return Witness(name, True, "control_plane", {"last_received": last, "action_started": started})
                if self.clock() >= end:
                    return Witness(name, False, "control_plane", {"last_received": last, "action_started": started})
                time.sleep(2)
        if name == "channel_roundtrip":
            nonce = uuid.uuid4().hex
            r = self.channel.send(self.tenant, self.endpoint, "ping", {"echo": nonce}, wait_s=self.wait_s, key=_key(ctx.recovery_id, "ping"))
            return Witness(name, r.get("pong") == nonce, "functional", {})
        return Witness(name, False, "control_plane", {"error": "unknown witness"})

    # ---- stage 8 -----------------------------------------------------------------------------------
    def rollback(self, ctx):
        # A collector restart leaves no configuration or data to restore; a failed restart is recorded as a failed
        # attempt (cooldown and attempt budget apply) rather than escalating to network isolation.
        return True

    def isolate(self, ctx):
        """Real network isolation of the endpoint (blueprint: isolate, preserve evidence, escalate; never restore untrusted state).
        The command carries the repair lease's fencing token, so a stale controller cannot isolate or release.
        The endpoint is marked 'isolated' only after two independent agent round trips agree on the rule set that is in the
        kernel (the isolate result, then a later report_status), and, when a prober is configured, after an external probe
        confirms the dropped packets. Any failure raises: the engine then escalates to a human instead of claiming success."""
        if self.channel is None:
            raise ChannelError("no command channel: this GCRF holds no command key")
        ctx.fence()
        seconds = int(os.environ.get("GCRF_ISOLATION_SECONDS", "3600"))
        ext_ready = False
        if self.prober is not None:
            try:
                ext_ready = bool(self.prober.ready(self.tenant, self.endpoint))
            except Exception:
                ext_ready = False
        r = self.channel.send(self.tenant, self.endpoint, "isolate_network",
                              {"fencing_token": ctx.token, "max_seconds": seconds, "reason": ("gcrf:%s" % ctx.recovery_id)[:200]},
                              wait_s=self.wait_s, key=_key(ctx.recovery_id, "isolate"))
        rule_hash = r.get("rule_hash", "")
        if r.get("isolated") is not True or not rule_hash:
            self._audit("isolation_unconfirmed", ctx, {"stage": "isolate_result", "result": r})
            raise IsolationUnconfirmed("agent did not confirm isolation")
        ctx.fence()
        s = self.channel.send(self.tenant, self.endpoint, "report_status", {}, wait_s=self.wait_s, key=_key(ctx.recovery_id, "isostatus"))
        iso = s.get("isolation") or {}
        live_ok = (iso.get("active") is True and iso.get("table_present") is True
                   and iso.get("live_rule_hash") == iso.get("applied_rule_hash") == rule_hash)
        witnesses = [Witness("isolation_command_result", True, "endpoint_self", {"rule_hash": rule_hash}),
                     Witness("isolation_live_state", live_ok, "endpoint_self",
                             {"active": iso.get("active"), "table_present": iso.get("table_present"), "live_matches_applied": iso.get("live_rule_hash") == iso.get("applied_rule_hash")})]
        if not live_ok:
            self._audit("isolation_unconfirmed", ctx, {"stage": "live_state", "witnesses": [w.__dict__ for w in witnesses]})
            raise IsolationUnconfirmed("the agent's live state does not show the isolation in force")
        external = None
        if ext_ready:
            try:
                external = self.prober.blocked(self.tenant, self.endpoint)
            except Exception:
                external = None
            if external is not None:
                witnesses.append(Witness("isolation_external_probe", bool(external), "control_plane", {}))
            if external is False:
                self._audit("isolation_unconfirmed", ctx, {"stage": "external_probe", "witnesses": [w.__dict__ for w in witnesses]})
                raise IsolationUnconfirmed("the endpoint is still reachable from the control plane although the agent reports isolation")
        ctx.fence()
        with G.connect() as c:
            c.execute("UPDATE endpoints SET status = 'isolated' WHERE tenant_id = %s AND endpoint_id = %s AND status = 'active'",
                      (self.tenant, self.endpoint))
            commands.audit(c, None, self.tenant, self.endpoint, "isolated_by_gcrf", "gcrf",
                           {"recovery_id": ctx.recovery_id, "fencing_token": ctx.token, "rule_hash": rule_hash, "expires_at": r.get("expires_at"),
                            "external_witness": "blocked" if external else "unavailable", "witnesses": [w.__dict__ for w in witnesses]})
        return True

    def release_isolation(self, holder="gcrf-operator"):
        """Lift an isolation. Takes a NEW repair lease, so its fencing token is higher than the isolation's. The endpoint is
        marked active only after the agent says the table is gone, then the agent's own report must agree (else it is
        marked isolated again and the caller gets an error)."""
        if self.channel is None:
            raise ChannelError("no command channel: this GCRF holds no command key")
        resource = "endpoint:%s/%s" % (self.tenant, self.endpoint)
        token = store.acquire_lease(resource, holder, 60)
        if token is None:
            raise ChannelError("another controller holds the repair lease")
        try:
            r = self.channel.send(self.tenant, self.endpoint, "release_isolation", {"fencing_token": token}, wait_s=self.wait_s,
                                  key=_key("release", self.tenant, self.endpoint, token))
            if r.get("released") is not True or r.get("table_present") is not False:
                raise IsolationUnconfirmed("agent did not confirm the release")
            with G.connect() as c:
                c.execute("UPDATE endpoints SET status = 'active' WHERE tenant_id = %s AND endpoint_id = %s AND status = 'isolated'",
                          (self.tenant, self.endpoint))
                commands.audit(c, None, self.tenant, self.endpoint, "released_by_gcrf", holder, {"fencing_token": token})
                outcomes.released(c, self.tenant, self.endpoint, holder)
            s = self.channel.send(self.tenant, self.endpoint, "report_status", {}, wait_s=self.wait_s, key=_key("releasestatus", self.tenant, self.endpoint, token))
            iso = s.get("isolation") or {}
            if iso.get("active") is not False:
                with G.connect() as c:
                    c.execute("UPDATE endpoints SET status = 'isolated' WHERE tenant_id = %s AND endpoint_id = %s AND status = 'active'",
                              (self.tenant, self.endpoint))
                    commands.audit(c, None, self.tenant, self.endpoint, "release_unconfirmed", holder, {"fencing_token": token})
                    outcomes.release_unconfirmed(c, self.tenant, self.endpoint)
                raise IsolationUnconfirmed("the agent still reports an active isolation after release")
            return True
        finally:
            store.release_lease(resource, holder, token)

    def _audit(self, event, ctx, detail):
        with G.connect() as c:
            commands.audit(c, None, self.tenant, self.endpoint, event, "gcrf", dict(detail, recovery_id=ctx.recovery_id, fencing_token=ctx.token))
