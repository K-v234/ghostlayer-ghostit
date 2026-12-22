"""GCRF controller: observes the configured resources, runs recovery transactions, resumes approved ones.
Environment: GCRF_RESOURCES (JSON list), GCRF_POLL_S (30), GCRF_ACTIONS_ENABLED (false = simulation; the old GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED is ignored).
Example resource: {"tenant":"default","kind":"consumer","group":"ghost-detection-v1-standard","topic":"ghost.events.v2",
                   "critical_group":"ghost-detection-v1-critical","critical_topic":"ghost.events.critical.v2"}"""
import json
import logging
import os
import time

import ghost_otel
from . import engine as E
from . import isolation_desk
from . import reconcile
from . import store
from .adapters import ConsumerLagAdapter, RedpandaProbe
from .endpoint import EndpointAdapter
from .executor import CommandChannel
from .probe import TcpProbe
from .telemetry import ClickHouseTelemetry

log = logging.getLogger("gcrf")
ALIVE = os.environ.get("GCRF_ALIVE_FILE", "/tmp/gcrf-alive")


def build(resources):
    probe = RedpandaProbe()
    out = {}
    channel, telemetry, prober = CommandChannel.from_env(), ClickHouseTelemetry(), TcpProbe.from_env()
    if channel is None:
        log.warning("GCRF holds no command key: it observes and diagnoses but cannot send any command (run scripts/gcrf_unlock.sh)")
    for r in resources:
        if r.get("kind") == "endpoint":
            key = "endpoint:%s/%s" % (r["tenant"], r["endpoint"])
            out[key] = (r["tenant"], EndpointAdapter(r["tenant"], r["endpoint"], channel, telemetry,
                                                      silence_s=r.get("silence_s"), sustain=r.get("sustain", 2), prober=prober))
            continue
        if r.get("kind") != "consumer":
            raise SystemExit("unknown resource kind: %r" % r.get("kind"))
        key = "consumer:%s:%s" % (r["group"], r["topic"])
        out[key] = (r.get("tenant", "default"), ConsumerLagAdapter(
            probe, r["group"], r["topic"], r.get("critical_group"), r.get("critical_topic")))
    return out


def cycle(eng, adapters, last):
    try:
        isolation_desk.cycle(adapters, eng.simulate)
    except Exception as e:                              # the desk must never stop the repair loop
        log.error("isolation desk: %s", e)
    try:
        reconcile.cycle(adapters, eng.simulate)
    except Exception as e:                              # reconciling expired isolations must never stop the repair loop either
        log.error("isolation reconcile: %s", e)
    for key, (tenant, adapter) in adapters.items():
        res = eng.run(tenant, key, adapter)
        if last.get(key) != (res.outcome, res.reason):
            log.info("%s -> %s %s", key, res.outcome, res.reason)
            last[key] = (res.outcome, res.reason)
    for rec in store.approved_recoveries():
        pair = adapters.get(rec["resource"])
        if pair:
            res = eng.resume(str(rec["recovery_id"]), pair[1])
            log.info("approved recovery %s -> %s", rec["recovery_id"], res.outcome)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [gcrf] %(levelname)s %(message)s")
    ghost_otel.init("ghostit-gcrf")
    adapters = build(json.loads(os.environ.get("GCRF_RESOURCES", "[]")))
    eng = E.Engine()
    log.info("GCRF started: %d resource(s), %s, trusted signers: %s", len(adapters),
             "SIMULATION (nothing is executed)" if eng.simulate else "ACTIONS ENABLED", sorted(eng.trust))
    last, poll = {}, float(os.environ.get("GCRF_POLL_S", 30))
    while True:
        try:
            with ghost_otel.span("gcrf.cycle", resources=len(adapters)):
                eng.reconcile()
                cycle(eng, adapters, last)
        except Exception as e:
            log.error("cycle failed (will retry): %s", e)
        open(ALIVE, "w").write(str(time.time()))
        time.sleep(poll)


if __name__ == "__main__":
    main()
