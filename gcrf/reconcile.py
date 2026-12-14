"""Isolations whose deadline has passed (Ghost LIFE: the database must say what the machine really is).
The agent lifts an isolation by itself at its deadline (its watchdog), but the database keeps 'isolated' until somebody releases it, so the
console would show a machine as isolated long after it was freed. Each cycle this looks at the endpoints marked isolated, and once the deadline
(plus a grace period) has passed it sends the normal signed, fenced release through EndpointAdapter.release_isolation: the agent answers that the
table is gone (releasing twice is harmless), the endpoint is marked active only after that answer, the case is closed as released by
'gcrf-deadline', and a second report_status must agree.
Never in simulation (nothing was really isolated). An unreachable agent leaves the endpoint marked isolated and is retried, not forgotten.
Environment: GCRF_RECONCILE_GRACE_S (120) wait after the deadline; GCRF_RECONCILE_RETRY_S (600) pause between attempts on one endpoint;
GCRF_ISOLATION_SECONDS (3600) is only used when the isolation has no recorded deadline."""
import logging
import os
import time

import ghostit_db as G
from control import commands

log = logging.getLogger("gcrf")
WHO = "gcrf-deadline"
_last = {}          # (tenant, endpoint) -> time of the last attempt


def deadline(c, tenant, endpoint):
    """When the agent was told to lift this isolation: the agent's own expires_at from the audit of the isolation, else the case's isolated_at
    plus the configured length. None when nothing records it (then the endpoint is left alone: it may have been marked by hand)."""
    row = c.execute("SELECT detail FROM command_audit WHERE tenant_id = %s AND endpoint_id = %s AND event = 'isolated_by_gcrf' "
                    "ORDER BY audit_id DESC LIMIT 1", (tenant, endpoint)).fetchone()
    exp = (row["detail"] or {}).get("expires_at") if row else None
    if exp:
        return float(exp)
    o = c.execute("SELECT extract(epoch FROM isolated_at) AS t FROM response_outcomes WHERE tenant_id = %s AND endpoint_id = %s "
                  "AND isolated_at IS NOT NULL ORDER BY isolated_at DESC LIMIT 1", (tenant, endpoint)).fetchone()
    if o and o["t"] is not None:
        return float(o["t"]) + int(os.environ.get("GCRF_ISOLATION_SECONDS", "3600"))
    return None


def cycle(adapters, simulate, now=time.time):
    """Returns how many endpoints were reconciled."""
    if simulate:
        return 0
    grace, retry = int(os.environ.get("GCRF_RECONCILE_GRACE_S", "120")), int(os.environ.get("GCRF_RECONCILE_RETRY_S", "600"))
    done = 0
    for tenant, adapter in adapters.values():
        endpoint = getattr(adapter, "endpoint", None)
        if endpoint is None or not hasattr(adapter, "release_isolation"):
            continue
        with G.connect() as c:
            row = c.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
            if not row or row["status"] != "isolated":
                continue
            due = deadline(c, tenant, endpoint)
        t = now()
        if due is None or t < due + grace or t - _last.get((tenant, endpoint), 0) < retry:
            continue
        _last[(tenant, endpoint)] = t
        try:
            adapter.release_isolation(WHO)
        except Exception as e:                      # unreachable agent, another controller holds the lease, policy refuses: try again later
            log.error("expired isolation of %s/%s could not be reconciled (will retry in %ss): %s", tenant, endpoint, retry, e)
            continue
        with G.connect() as c:
            commands.audit(c, None, tenant, endpoint, "isolation_deadline_reconciled", WHO, {"deadline": due})
        log.warning("isolation of %s/%s passed its deadline: the agent confirmed the release and the endpoint is active again", tenant, endpoint)
        done += 1
    return done
