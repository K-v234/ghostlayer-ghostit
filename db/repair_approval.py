"""Two-person rule for GCRF repairs (blueprint section 02/06).

A repair that stopped at awaiting_approval needs TWO different platform operators: the first approval opens a pending row in the
approvals table, a second operator with approvals:decide closes it. The table's own check constraint (decided_by <> requested_by)
means the rule holds even if this code is bypassed. Rejecting needs one operator (the safe direction) and cancels any pending approval.
"""
import json

ACTION = "gcrf_recovery"
TTL_SECONDS = 3600


def _identity():
    import identity
    return identity


def _operator(conn, user_id):
    u = conn.execute("SELECT user_id, username, tenant_id, status FROM users WHERE user_id = %s", (user_id,)).fetchone()
    if not u or u["status"] != "active" or u["tenant_id"] is not None:
        raise ValueError("only an active platform operator can approve a repair")
    return u


def pending(conn, recovery_id):
    """The live first approval for this repair, locked for the caller's transaction, or None."""
    return conn.execute(
        "SELECT a.approval_id, a.requested_by, u.username AS requested_by_name FROM approvals a JOIN users u ON u.user_id = a.requested_by "
        "WHERE a.action = %s AND a.subject_ref = %s AND a.status = 'pending' AND a.expires_at > now() "
        "ORDER BY a.requested_at DESC LIMIT 1 FOR UPDATE OF a", (ACTION, str(recovery_id))).fetchone()


def first_approval(conn, tenant_id, recovery_id, user_id, ttl=TTL_SECONDS, audit=None):
    _operator(conn, user_id)
    row = conn.execute("INSERT INTO approvals (tenant_id, action, subject_ref, payload, requested_by, expires_at) "
                       "VALUES (%s, %s, %s, %s::jsonb, %s, now() + make_interval(secs => %s)) RETURNING approval_id",
                       (tenant_id, ACTION, str(recovery_id), json.dumps({"recovery_id": str(recovery_id)}), user_id, ttl)).fetchone()
    aid = str(row["approval_id"])
    (audit or _identity().audit)(conn, "repair_first_approval", str(user_id), tenant_id, aid, {"recovery_id": str(recovery_id)})
    return aid


def second_approval(conn, approval_id, user_id, note="", perms=None, audit=None):
    a = conn.execute("SELECT * FROM approvals WHERE approval_id = %s FOR UPDATE", (approval_id,)).fetchone()
    if a is None or a["action"] != ACTION:
        raise ValueError("unknown repair approval")
    if a["status"] != "pending":
        raise ValueError("approval is already %s" % a["status"])
    _operator(conn, user_id)
    if str(a["requested_by"]) == str(user_id):
        raise ValueError("a second operator must approve: nobody can approve their own request")
    if "approvals:decide" not in (perms or _identity().permissions_of)(conn, user_id):
        raise ValueError("this operator lacks the approvals:decide permission")
    if conn.execute("SELECT %s::timestamptz <= now() AS e", (a["expires_at"],)).fetchone()["e"]:
        conn.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = %s", (approval_id,))
        raise ValueError("the first approval has expired; start again")
    conn.execute("UPDATE approvals SET status = 'approved', decided_by = %s, decided_at = now(), decision_note = %s WHERE approval_id = %s",
                 (user_id, note, approval_id))
    (audit or _identity().audit)(conn, "repair_second_approval", str(user_id), a["tenant_id"], str(approval_id), {"note": note})
    return "approved"


def cancel(conn, recovery_id, user_id, audit=None):
    rows = conn.execute("UPDATE approvals SET status = 'cancelled' WHERE action = %s AND subject_ref = %s AND status = 'pending' "
                        "RETURNING approval_id, tenant_id", (ACTION, str(recovery_id))).fetchall()
    for r in rows:
        (audit or _identity().audit)(conn, "repair_approval_cancelled", str(user_id), r["tenant_id"], str(r["approval_id"]), {})
    return len(rows)
