"""Isolation proposals and their outcome cases for the dashboard (item: approvals screen).
Read side and tenant checks only: the decisions themselves go through gcrf.isolation_desk (approve / deny) and gcrf.outcomes (verdict), which
hold the real rules (a named human other than the requester, tenant policy, expiry). Everything here is scoped to one tenant; another
tenant's id is answered exactly like one that does not exist."""
import uuid


def _uid(v):
    try:
        return str(uuid.UUID(str(v)))
    except ValueError:
        return None


def _s(v):
    return None if v is None else str(v)


def list_cases(conn, tenant, status=None, limit=50):
    limit = max(1, min(int(limit), 200))
    rows = conn.execute(
        """SELECT p.proposal_id, p.endpoint_id, p.incident_id, p.source, p.severity, p.reason, p.status, p.requested_by, p.created_at, p.expires_at,
                  p.decided_by, p.decided_at, p.decision_note,
                  o.outcome_id, o.outcome, o.why, o.verdict, o.verdict_by, o.verdict_note, o.features -> 'history' AS history
           FROM isolation_proposals p LEFT JOIN response_outcomes o ON o.proposal_id = p.proposal_id
           WHERE p.tenant_id = %s AND (%s::text IS NULL OR p.status = %s)
           ORDER BY p.created_at DESC LIMIT %s""", (tenant, status, status, limit)).fetchall()
    items = []
    for r in rows:
        items.append({
            "proposal_id": _s(r["proposal_id"]), "endpoint_id": r["endpoint_id"], "incident_id": r["incident_id"], "source": r["source"],
            "severity": r["severity"], "reason": r["reason"], "status": r["status"], "requested_by": r["requested_by"],
            "created_at": _s(r["created_at"]), "expires_at": _s(r["expires_at"]), "decided_by": r["decided_by"], "decided_at": _s(r["decided_at"]),
            "decision_note": r["decision_note"],
            "case": None if r["outcome_id"] is None else {
                "outcome_id": _s(r["outcome_id"]), "outcome": r["outcome"], "why": r["why"], "verdict": r["verdict"], "verdict_by": r["verdict_by"],
                "verdict_note": r["verdict_note"], "history": r["history"]},
        })
    return {"total": len(items), "proposals": items}


def proposal_in_tenant(conn, tenant, proposal_id):
    u = _uid(proposal_id)
    return u is not None and conn.execute("SELECT 1 FROM isolation_proposals WHERE proposal_id = %s AND tenant_id = %s", (u, tenant)).fetchone() is not None


def outcome_in_tenant(conn, tenant, outcome_id):
    u = _uid(outcome_id)
    return u is not None and conn.execute("SELECT 1 FROM response_outcomes WHERE outcome_id = %s AND tenant_id = %s", (u, tenant)).fetchone() is not None
