"""Two-person rule for PERMANENT customer erasure (blueprint section 02/06 pattern, same as GCRF repairs).

The first platform operator's request opens a pending row in the approvals table; a DIFFERENT active platform operator with
approvals:decide approves it, and only then does the erasure run. The table's check constraint (decided_by <> requested_by) keeps the rule
true even if this code is bypassed. A rejection needs a different operator (the constraint covers it too); the requester may cancel their own.
"""
import json

ACTION = "tenant_erasure"
TTL_SECONDS = 3600


def _identity():
    import identity
    return identity


def _operator(conn, user_id):
    u = conn.execute("SELECT user_id, username, tenant_id, status FROM users WHERE user_id = %s", (user_id,)).fetchone()
    if not u or u["status"] != "active" or u["tenant_id"] is not None:
        raise ValueError("only an active platform operator can handle an erasure")
    return u


def pending(conn, customer_id=None):
    sql = ("SELECT a.approval_id, a.subject_ref AS customer_id, a.requested_by, u.username AS requested_by_name, a.requested_at, a.expires_at "
           "FROM approvals a JOIN users u ON u.user_id = a.requested_by WHERE a.action = %s AND a.status = 'pending' AND a.expires_at > now()")
    args = [ACTION]
    if customer_id is not None:
        sql += " AND a.subject_ref = %s"
        args.append(customer_id)
    return conn.execute(sql + " ORDER BY a.requested_at DESC", args).fetchall()


def request(conn, customer_id, user_id, ttl=TTL_SECONDS, audit=None):
    """(approval_id, is_new). Repeating the request for a customer that already has a live one returns that one."""
    _operator(conn, user_id)
    if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = %s", (customer_id,)).fetchone() is None:
        raise ValueError("unknown customer: erasure needs a registered tenant")
    live = pending(conn, customer_id)
    if live:
        return str(live[0]["approval_id"]), False
    row = conn.execute("INSERT INTO approvals (tenant_id, action, subject_ref, payload, requested_by, expires_at) "
                       "VALUES (%s, %s, %s, %s::jsonb, %s, now() + make_interval(secs => %s)) RETURNING approval_id",
                       (customer_id, ACTION, customer_id, json.dumps({"customer_id": customer_id}), user_id, ttl)).fetchone()
    aid = str(row["approval_id"])
    (audit or _identity().audit)(conn, "erasure_requested", str(user_id), customer_id, aid, {"customer_id": customer_id})
    return aid, True


def _load(conn, approval_id):
    a = conn.execute("SELECT * FROM approvals WHERE approval_id = %s FOR UPDATE", (approval_id,)).fetchone()
    if a is None or a["action"] != ACTION:
        raise ValueError("unknown erasure approval")
    if a["status"] != "pending":
        raise ValueError("approval is already %s" % a["status"])
    return a


def _second(conn, approval_id, user_id, perms):
    a = _load(conn, approval_id)
    _operator(conn, user_id)
    if str(a["requested_by"]) == str(user_id):
        raise ValueError("a second operator must decide: nobody can decide on their own request")
    if "approvals:decide" not in (perms or _identity().permissions_of)(conn, user_id):
        raise ValueError("this operator lacks the approvals:decide permission")
    if conn.execute("SELECT %s::timestamptz <= now() AS e", (a["expires_at"],)).fetchone()["e"]:
        conn.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = %s", (approval_id,))
        raise ValueError("the request has expired; start again")
    return a


def approve(conn, approval_id, user_id, note="", perms=None, audit=None):
    """Second operator approves. Returns the customer id to erase."""
    a = _second(conn, approval_id, user_id, perms)
    conn.execute("UPDATE approvals SET status = 'approved', decided_by = %s, decided_at = now(), decision_note = %s WHERE approval_id = %s",
                 (user_id, note, approval_id))
    (audit or _identity().audit)(conn, "erasure_approved", str(user_id), a["tenant_id"], str(approval_id), {"note": note})
    return a["subject_ref"]


def reject(conn, approval_id, user_id, note="", perms=None, audit=None):
    a = _second(conn, approval_id, user_id, perms)
    conn.execute("UPDATE approvals SET status = 'rejected', decided_by = %s, decided_at = now(), decision_note = %s WHERE approval_id = %s",
                 (user_id, note, approval_id))
    (audit or _identity().audit)(conn, "erasure_rejected", str(user_id), a["tenant_id"], str(approval_id), {"note": note})
    return "rejected"


def cancel(conn, approval_id, user_id, audit=None):
    """Only the operator who asked may withdraw their own pending request."""
    a = _load(conn, approval_id)
    if str(a["requested_by"]) != str(user_id):
        raise ValueError("only the operator who requested the erasure can cancel it")
    conn.execute("UPDATE approvals SET status = 'cancelled' WHERE approval_id = %s", (approval_id,))
    (audit or _identity().audit)(conn, "erasure_cancelled", str(user_id), a["tenant_id"], str(approval_id), {})
    return "cancelled"
