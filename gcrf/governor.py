"""Anti-abuse controls for self-healing (blueprint 9.3 G): an attacker must not be able to trigger endless
restarts or force expensive repair. Per-resource cooldown with exponential backoff, a maximum number of
consecutive failed attempts, a global and a per-tenant hourly budget, and a circuit breaker per capsule.
All timing uses the database clock, so a restarting controller cannot reset it."""
import os

from . import store

COOLDOWN_CAP_S = 6 * 3600


class Limits:
    def __init__(self, global_per_hour=None, tenant_per_hour=None, breaker_failures=None, breaker_open_s=None):
        e = os.environ.get
        self.global_per_hour = int(e("GCRF_GLOBAL_PER_HOUR", 30)) if global_per_hour is None else global_per_hour
        self.tenant_per_hour = int(e("GCRF_TENANT_PER_HOUR", 12)) if tenant_per_hour is None else tenant_per_hour
        self.breaker_failures = int(e("GCRF_BREAKER_FAILURES", 3)) if breaker_failures is None else breaker_failures
        self.breaker_open_s = int(e("GCRF_BREAKER_OPEN_S", 900)) if breaker_open_s is None else breaker_open_s


def failure_streak(rows):
    n = 0
    for r in rows:
        if r["cleared"] or r["simulated"]:
            continue
        if r["state"] == "committed":
            break
        if r["state"] in store.FAIL_STATES:
            n += 1
    return n


def admit(tenant, resource, manifest, limits=None):
    """(True, "") or (False, reason). reason is one of circuit_open, escalate, cooldown, budget."""
    lim = limits or Limits()
    cid, rb = manifest["capsule_id"], manifest["recovery_budget"]
    b = store.breaker(cid)
    if b and b["state"] == "open" and (b["open_s"] or 0) < lim.breaker_open_s:
        return False, "circuit_open"
    rows = [r for r in store.history(resource, cid) if not r["cleared"]]
    fails = failure_streak(rows)
    if fails >= rb["max_attempts"]:
        return False, "escalate"
    if rows:
        wait = min(rb["cooldown_seconds"] * (2 ** fails), COOLDOWN_CAP_S)
        if rows[0]["age_s"] < wait:
            return False, "cooldown"
    if store.count_recent(None) >= lim.global_per_hour or store.count_recent(tenant) >= lim.tenant_per_hour:
        return False, "budget"
    return True, ""


def record_outcome(capsule_id, committed, limits=None):
    store.breaker_record(capsule_id, committed, (limits or Limits()).breaker_failures)
