"""Deception Operations read API (blueprint 04, workspace 'Deception Operations').
Assets come from the canary service's registry file (shared bind mount); interaction history from ClickHouse
(type = 'canary_hit', always bounded by received_dt). The canary registry carries no tenant: the whole deployment belongs to
one tenant (GHOST_DECEPTION_TENANT, default customer-test-001); every other tenant sees none of it. Nothing here writes."""
import json
import os

REGISTRY_PATH = os.environ.get("CANARY_REGISTRY_PATH", "/root/ghostlayer/data/canary_registry.json")

HIT_SQL = ("SELECT min(id) AS id, toString(received_dt) AS at, file, daddr, any(comm) AS comm, any(reasons) AS reasons FROM ghost_events "
           "WHERE received_dt > now() - INTERVAL {d:UInt32} DAY AND type = 'canary_hit' AND customer_id = {t:String} "
           "GROUP BY received_dt, file, daddr ORDER BY received_dt DESC LIMIT 100")   # an alert is stored twice (kind raw + kind alert): one row per hit


def deploy_tenant():
    return os.environ.get("GHOST_DECEPTION_TENANT", "customer-test-001")


def load_registry(path=None):
    """The registry as a dict, or None when it cannot be read."""
    try:
        with open(path or REGISTRY_PATH) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _asset(t):
    kind = t.get("token_type") or "file"
    target = str(t.get("value") or "")
    if target.startswith("http:"):
        target = target[5:]
    return {"asset_id": t.get("token_id"), "kind": kind, "description": t.get("description") or "", "target": target,
            "state": "armed", "created_at": t.get("created_at"), "hit_count": int(t.get("hit_count") or 0), "last_hit": t.get("last_hit")}


def _hit(h):
    r = h.get("reasons")
    if isinstance(r, str):
        try:
            r = json.loads(r)
        except ValueError:
            r = [r] if r else []
    return {"event_id": h.get("id"), "at": h.get("at"), "asset": h.get("file") or "", "source": h.get("daddr") or "",
            "comm": h.get("comm") or "", "method": next((x[7:] for x in (r or []) if isinstance(x, str) and x.startswith("method:")), "")}


def overview(tenant, deployment_tenant, registry, hit_rows, hits_error=None):
    """Pure function: what one tenant may see."""
    mine = tenant == deployment_tenant
    assets = sorted((_asset(t) for t in (registry or {}).values() if isinstance(t, dict)), key=lambda a: a["created_at"] or "") if mine else []
    kinds = {a["kind"] for a in assets}
    comps = [
        {"name": "File canaries", "live": "file" in kinds, "note": "fake credential files watched for access"},
        {"name": "HTTP canaries", "live": "http" in kinds, "note": "fake API endpoints on the canary service"},
        {"name": "Honeypots", "live": False, "note": "orchestrator exists but no honeypot is deployed (needs a container runtime for isolated decoys)"},
        {"name": "Moving-target rotation", "live": False, "note": "rotator exists but is not running as a service; rotation state is in memory only"},
    ]
    return {"assets": assets, "components": comps, "interactions": [_hit(h) for h in hit_rows] if mine else [],
            "registry_readable": registry is not None, "hits_error": hits_error,
            "note": None if mine else "no deception assets are deployed for your tenant"}


def register(r, verify_session, ch):
    from fastapi import Depends
    import authz

    @r.get("/deception/overview")
    def deception_overview(days: int = 30, s=Depends(verify_session)):
        t = authz.require_tenant(s, "deception:read")        # the session's own tenant only; operators have no tenant data
        days = max(1, min(int(days), 90))
        rows, err = [], None
        if ch is not None and t == deploy_tenant():
            try:
                rows = ch.rows(HIT_SQL, {"t": t, "d": days})
            except Exception:
                err = "interaction history is temporarily unavailable"
        return overview(t, deploy_tenant(), load_registry(), rows, err)
