"""Authorization for the dashboard API (blueprint P0: no static admin, no super-admin bypass).

A session is {username, user_id, tenant_id, roles, permissions, expires}. tenant_id is None only for platform operators,
who manage tenants and operate the platform but have NO implicit access to a tenant's data. Everything fails closed:
a session without user_id (e.g. one created by the old tenancy.json login) has no tenant and no permissions.
"""
from fastapi import HTTPException

DENIED = "this action is not allowed for your account"


def tenant_of(s):
    """The tenant a session belongs to, or None (platform operator / invalid session)."""
    return (s or {}).get("tenant_id") if (s or {}).get("user_id") else None


def is_platform(s):
    return bool(s and s.get("user_id") and not s.get("tenant_id"))


def has(s, permission):
    return bool(s) and permission in (s.get("permissions") or [])


def require_tenant(s, permission):
    """The caller's tenant id, only when the session belongs to a tenant and holds the permission. Never returns None."""
    t = tenant_of(s)
    if not t or not has(s, permission):
        raise HTTPException(403, DENIED)
    return t


def require_platform(s, permission):
    if not is_platform(s) or not has(s, permission):
        raise HTTPException(403, "this action requires a platform operator")


def require_identity(s):
    """Any real identity (a tenant user or a platform operator); a legacy or empty session is refused."""
    if not (tenant_of(s) or is_platform(s)):
        raise HTTPException(403, DENIED)


def session_record(user, expires):
    """The stored session for an authenticated identity.authenticate() result."""
    return {"username": user["username"], "user_id": user["user_id"], "tenant_id": user["tenant_id"],
            "roles": list(user["roles"]), "permissions": sorted(user["permissions"]), "expires": expires}


def alert_in_tenant(a, tenant, endpoint_ids):
    """An alert belongs to a tenant by its own customer_id, or (when it has none) by the endpoint it came from. Unknown -> no."""
    cid = a.get("customer_id")
    if cid:
        return cid == tenant
    mid = a.get("machine_id")
    return bool(mid) and mid in endpoint_ids


def filter_alerts(rows, tenant, endpoint_ids):
    return [a for a in rows if alert_in_tenant(a, tenant, endpoint_ids)]
