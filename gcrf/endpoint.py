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

from .engine import Adapter, Diagnosis, Witness
from .executor import ActionFailed, ChannelError
from .telemetry import TelemetryError

log = logging.getLogger("gcrf.endpoint")


def _key(*parts):
    return "-".join(str(p).replace(":", "-") for p in parts)[:128]


class EndpointAdapter(Adapter):
    component = "endpoint_agent"

    def __init__(self, tenant, endpoint, channel, telemetry, silence_s=None, sustain=2, fresh_wait_s=45, clock=time.time, wait_s=25):
        self.tenant, self.endpoint, self.channel, self.telemetry = tenant, endpoint, channel, telemetry
        self.silence_s = int(os.environ.get("GCRF_SILENCE_S", 120)) if silence_s is None else silence_s
        self.sustain, self.fresh_wait_s, self.clock, self.wait_s = sustain, fresh_wait_s, clock, wait_s
        self._silent = 0

    # ---- capability --------------------------------------------------------------------------------
    def supported_actions(self):
        return {"restart_collector"} if self.channel is not None else set()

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
        return {"criticality_score": 30, "blast_radius_count": 1, "unknown_dependencies": False}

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
        with G.connect() as c:
            c.execute("UPDATE endpoints SET status = 'isolated' WHERE tenant_id = %s AND endpoint_id = %s AND status = 'active'",
                      (self.tenant, self.endpoint))
            commands.audit(c, None, self.tenant, self.endpoint, "isolated_by_gcrf", "gcrf", {"recovery_id": ctx.recovery_id})
        return True
