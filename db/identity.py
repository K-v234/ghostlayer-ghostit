"""Ghost IT identity (blueprint section 02/06): tenants, users, roles, two-person approvals, audit.

All functions take an open psycopg connection (dict rows, see ghostit_db.connect) and never commit: the caller owns the
transaction. Passwords are hashed with scrypt (standard library); nothing here ever logs or returns a password.
CLI (run inside a service container that can reach PostgreSQL):
  python3 identity.py bootstrap <username>       first platform admin (password from GHOST_BOOTSTRAP_PASSWORD or prompt)
  python3 identity.py create-tenant <id> <name>
  python3 identity.py add-operator <username>   second/additional platform operator (password from GHOST_NEW_PASSWORD or prompt)
  python3 identity.py add-user <username> <tenant_id> <role>   (password from GHOST_NEW_PASSWORD or prompt)
  python3 identity.py set-password <username>    new password (GHOST_NEW_PASSWORD or prompt); clears lockout; audited
  python3 identity.py selftest                   exercises everything inside a transaction that is rolled back
"""
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import uuid

MAX_FAILURES = 5
LOCK_MINUTES = 15
_N, _R, _P = 2 ** 14, 8, 1
_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{2,63}$")


# ---------------------------------------------------------------- passwords
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return "scrypt$%d$%d$%d$%s$%s" % (_N, _R, _P, salt.hex(), h.hex())


def verify_password(pw: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, h = stored.split("$")
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=len(h) // 2)
        return hmac.compare_digest(calc.hex(), h)
    except (ValueError, TypeError):
        return False


_DUMMY = hash_password("not-a-real-password-for-timing")


def validate_password(pw: str):
    if not isinstance(pw, str) or len(pw) < 12:
        raise ValueError("password must be at least 12 characters")
    if len(set(pw)) < 5:
        raise ValueError("password is too repetitive")


# ---------------------------------------------------------------- audit
def audit(conn, event, actor="", tenant_id=None, subject="", detail=None, ip=""):
    conn.execute("INSERT INTO auth_audit (tenant_id, actor, event, subject, detail, ip) VALUES (%s,%s,%s,%s,%s::jsonb,%s)",
                 (tenant_id, actor, event, subject, json.dumps(detail or {}), ip))


# ---------------------------------------------------------------- tenants / users
def create_tenant(conn, tenant_id, name, actor=""):
    if not _TENANT_RE.match(tenant_id or ""):
        raise ValueError("tenant id must be 2-63 chars of a-z 0-9 _ -")
    conn.execute("INSERT INTO tenants (tenant_id, name) VALUES (%s, %s)", (tenant_id, name or tenant_id))
    audit(conn, "tenant_created", actor, tenant_id, tenant_id)


def create_user(conn, username, password, tenant_id, roles, actor="", must_change=False, display_name=""):
    username = (username or "").strip().lower()
    if not _USER_RE.match(username):
        raise ValueError("invalid username")
    validate_password(password)
    if not roles:
        raise ValueError("a user needs at least one role")
    row = conn.execute("INSERT INTO users (username, tenant_id, password_hash, display_name, must_change_password, created_by) "
                       "VALUES (%s,%s,%s,%s,%s,%s) RETURNING user_id",
                       (username, tenant_id, hash_password(password), display_name, must_change, actor)).fetchone()
    uid = str(row["user_id"])
    for r in roles:
        conn.execute("INSERT INTO user_roles (user_id, role, granted_by) VALUES (%s,%s,%s)", (uid, r, actor))
    audit(conn, "user_created", actor, tenant_id, username, {"roles": list(roles)})
    return uid


def _active_platform_admins(conn, excluding=None):
    q = ("SELECT count(*) AS n FROM users u JOIN user_roles ur USING (user_id) "
         "WHERE ur.role='platform_admin' AND u.status='active'")
    if excluding:
        return conn.execute(q + " AND u.user_id <> %s", (excluding,)).fetchone()["n"]
    return conn.execute(q).fetchone()["n"]


def grant_role(conn, user_id, role, actor=""):
    conn.execute("INSERT INTO user_roles (user_id, role, granted_by) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (user_id, role, actor))
    u = conn.execute("SELECT tenant_id FROM users WHERE user_id=%s", (user_id,)).fetchone()
    audit(conn, "role_granted", actor, u and u["tenant_id"], str(user_id), {"role": role})


def revoke_role(conn, user_id, role, actor=""):
    if role == "platform_admin" and _active_platform_admins(conn, excluding=user_id) == 0:
        raise ValueError("cannot remove the last platform admin")
    conn.execute("DELETE FROM user_roles WHERE user_id=%s AND role=%s", (user_id, role))
    u = conn.execute("SELECT tenant_id FROM users WHERE user_id=%s", (user_id,)).fetchone()
    audit(conn, "role_revoked", actor, u and u["tenant_id"], str(user_id), {"role": role})


def set_user_status(conn, user_id, status, actor=""):
    if status == "disabled" and _active_platform_admins(conn, excluding=user_id) == 0 and conn.execute(
            "SELECT 1 FROM user_roles WHERE user_id=%s AND role='platform_admin'", (user_id,)).fetchone():
        raise ValueError("cannot disable the last platform admin")
    conn.execute("UPDATE users SET status=%s WHERE user_id=%s", (status, user_id))
    audit(conn, "user_" + status, actor, None, str(user_id))


def set_tenant_status(conn, tenant_id, status, actor=""):
    """Suspends, reinstates or offboards a tenant and writes an audit row. Suspending or offboarding disables every active user of the tenant;
    reinstating does NOT re-enable them (use set-user-status, one by one). Endpoints are not touched here: revoke them with control.cli
    (scripts/tenant_deactivate.sh does both). An offboarded tenant cannot be reinstated. Returns the number of users disabled."""
    actions = {"active": "tenant_reinstated", "suspended": "tenant_suspended", "offboarded": "tenant_offboarded"}
    if status not in actions:
        raise ValueError("status must be active, suspended or offboarded")
    t = conn.execute("SELECT status FROM tenants WHERE tenant_id=%s FOR UPDATE", (tenant_id,)).fetchone()
    if t is None:
        raise ValueError("unknown tenant")
    if t["status"] == "offboarded" and status != "offboarded":
        raise ValueError("an offboarded tenant cannot be reinstated")
    conn.execute("UPDATE tenants SET status=%s WHERE tenant_id=%s", (status, tenant_id))
    n = 0
    if status != "active":
        n = len(conn.execute("UPDATE users SET status='disabled' WHERE tenant_id=%s AND status='active' RETURNING user_id", (tenant_id,)).fetchall())
    audit(conn, actions[status], actor, tenant_id, tenant_id, {"users_disabled": n})
    return n


def set_password(conn, username, password, actor=""):
    """Replaces a user's password (never returned or logged), clears lockout and failed-login count, writes an audit row."""
    validate_password(password)
    u = conn.execute("SELECT user_id, tenant_id FROM users WHERE username=%s FOR UPDATE", ((username or "").strip().lower(),)).fetchone()
    if u is None:
        raise ValueError("unknown user")
    conn.execute("UPDATE users SET password_hash=%s, failed_logins=0, locked_until=NULL, must_change_password=false WHERE user_id=%s",
                 (hash_password(password), u["user_id"]))
    audit(conn, "password_set", actor, u["tenant_id"], str(u["user_id"]))


def permissions_of(conn, user_id):
    rows = conn.execute("SELECT DISTINCT rp.permission FROM user_roles ur JOIN role_permissions rp USING (role) "
                        "WHERE ur.user_id=%s", (user_id,)).fetchall()
    return {r["permission"] for r in rows}


def roles_of(conn, user_id):
    return sorted(r["role"] for r in conn.execute("SELECT role FROM user_roles WHERE user_id=%s", (user_id,)).fetchall())


def authenticate(conn, username, password, ip=""):
    """Returns {user_id, username, tenant_id, roles, permissions, must_change_password} or None. Locks after repeated failures."""
    username = (username or "").strip().lower()
    u = conn.execute("SELECT * FROM users WHERE username=%s FOR UPDATE", (username,)).fetchone()
    if u is None:
        verify_password(password or "", _DUMMY)               # same work for unknown users
        audit(conn, "login_failed", username, None, username, {"reason": "unknown"}, ip)
        return None
    locked = conn.execute("SELECT %s::timestamptz IS NOT NULL AND %s::timestamptz > now() AS l", (u["locked_until"], u["locked_until"])).fetchone()["l"]
    ok = verify_password(password or "", u["password_hash"])
    if locked or u["status"] != "active":
        audit(conn, "login_refused", username, u["tenant_id"], username, {"reason": "locked" if locked else "disabled"}, ip)
        return None
    if not ok:
        n = u["failed_logins"] + 1
        if n >= MAX_FAILURES:
            conn.execute("UPDATE users SET failed_logins=0, locked_until=now() + make_interval(mins => %s) WHERE user_id=%s", (LOCK_MINUTES, u["user_id"]))
            audit(conn, "login_locked", username, u["tenant_id"], username, {"minutes": LOCK_MINUTES}, ip)
        else:
            conn.execute("UPDATE users SET failed_logins=%s WHERE user_id=%s", (n, u["user_id"]))
            audit(conn, "login_failed", username, u["tenant_id"], username, {"reason": "password"}, ip)
        return None
    conn.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=now() WHERE user_id=%s", (u["user_id"],))
    audit(conn, "login_ok", username, u["tenant_id"], username, {}, ip)
    uid = str(u["user_id"])
    return {"user_id": uid, "username": username, "tenant_id": u["tenant_id"], "roles": roles_of(conn, uid),
            "permissions": permissions_of(conn, uid), "must_change_password": u["must_change_password"]}


def authorize(user, permission, tenant_id=None):
    """A permission applies inside the user's own tenant only. Platform users hold platform permissions only."""
    if not user or permission not in user["permissions"]:
        return False
    return tenant_id is None or user["tenant_id"] == tenant_id


# ---------------------------------------------------------------- approvals (two-person rule)
def request_approval(conn, tenant_id, action, subject_ref, payload, requested_by, ttl_seconds=900):
    u = conn.execute("SELECT tenant_id, status FROM users WHERE user_id=%s", (requested_by,)).fetchone()
    if not u or u["status"] != "active" or u["tenant_id"] != tenant_id:
        raise ValueError("requester must be an active user of the tenant")
    row = conn.execute("INSERT INTO approvals (tenant_id, action, subject_ref, payload, requested_by, expires_at) "
                       "VALUES (%s,%s,%s,%s::jsonb,%s, now() + make_interval(secs => %s)) RETURNING approval_id",
                       (tenant_id, action, subject_ref, json.dumps(payload or {}), requested_by, ttl_seconds)).fetchone()
    aid = str(row["approval_id"])
    audit(conn, "approval_requested", str(requested_by), tenant_id, aid, {"action": action, "subject": subject_ref})
    return aid


def decide_approval(conn, approval_id, decider_id, approve, note=""):
    """Returns the resulting status. Raises ValueError when the decider may not decide this approval."""
    a = conn.execute("SELECT * FROM approvals WHERE approval_id=%s FOR UPDATE", (approval_id,)).fetchone()
    if a is None:
        raise ValueError("unknown approval")
    if a["status"] != "pending":
        raise ValueError("approval is already %s" % a["status"])
    d = conn.execute("SELECT tenant_id, status FROM users WHERE user_id=%s", (decider_id,)).fetchone()
    if not d or d["status"] != "active" or d["tenant_id"] != a["tenant_id"]:
        raise ValueError("decider must be an active user of the same tenant")
    if str(a["requested_by"]) == str(decider_id):
        raise ValueError("nobody can decide their own request")
    if "approvals:decide" not in permissions_of(conn, decider_id):
        raise ValueError("decider lacks the approvals:decide permission")
    expired = conn.execute("SELECT %s::timestamptz <= now() AS e", (a["expires_at"],)).fetchone()["e"]
    status = "expired" if expired else ("approved" if approve else "rejected")
    if status == "expired":
        conn.execute("UPDATE approvals SET status='expired' WHERE approval_id=%s", (approval_id,))
    else:
        conn.execute("UPDATE approvals SET status=%s, decided_by=%s, decided_at=now(), decision_note=%s WHERE approval_id=%s",
                     (status, decider_id, note, approval_id))
    audit(conn, "approval_" + status, str(decider_id), a["tenant_id"], str(approval_id), {"note": note})
    return status


def is_approved(conn, approval_id, tenant_id=None):
    row = conn.execute("SELECT status, tenant_id, expires_at > now() AS live FROM approvals WHERE approval_id=%s", (approval_id,)).fetchone()
    return bool(row and row["status"] == "approved" and row["live"] and (tenant_id is None or row["tenant_id"] == tenant_id))


def expire_stale(conn):
    rows = conn.execute("UPDATE approvals SET status='expired' WHERE status='pending' AND expires_at <= now() RETURNING approval_id, tenant_id").fetchall()
    for r in rows:
        audit(conn, "approval_expired", "system", r["tenant_id"], str(r["approval_id"]))
    return len(rows)


def bootstrap_platform_admin(conn, username, password, actor="bootstrap"):
    """One-time, audited creation of the first platform admin. Refuses once any platform admin exists."""
    if conn.execute("SELECT 1 FROM user_roles WHERE role='platform_admin'").fetchone():
        raise ValueError("a platform admin already exists")
    uid = create_user(conn, username, password, None, ["platform_admin"], actor)
    audit(conn, "bootstrap", actor, None, username)
    return uid


# ---------------------------------------------------------------- self test (caller rolls back)
def selftest(conn):
    s = uuid.uuid4().hex[:8]
    t = "selftest-" + s
    create_tenant(conn, t, "Self test", "selftest")
    pw = "correct-horse-" + s
    if not conn.execute("SELECT 1 FROM user_roles WHERE role='platform_admin'").fetchone():
        bootstrap_platform_admin(conn, "selftest-root-" + s, pw)
    resp = create_user(conn, "resp-" + s, pw, t, ["responder"], "selftest")
    appr = create_user(conn, "appr-" + s, pw, t, ["approver"], "selftest")
    assert authenticate(conn, "resp-" + s, pw) is not None, "login works"
    assert authenticate(conn, "resp-" + s, "wrong-password-x") is None, "wrong password refused"
    me = authenticate(conn, "resp-" + s, pw)
    assert authorize(me, "commands:request", t) and not authorize(me, "commands:request", "other-tenant"), "tenant bound"
    aid = request_approval(conn, t, "command", "cmd-1", {"kind": "isolate"}, resp)
    try:
        decide_approval(conn, aid, resp, True)
        raise AssertionError("self approval must fail")
    except ValueError:
        pass
    assert decide_approval(conn, aid, appr, True) == "approved" and is_approved(conn, aid, t), "second person approves"
    return True


def _connect():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ghostit_db
    return ghostit_db.connect()


def _password(env, prompt):
    pw = os.environ.get(env)
    if pw:
        return pw
    a, b = getpass.getpass(prompt), getpass.getpass("again: ")
    if a != b:
        sys.exit("passwords differ")
    return a


def main(argv):
    if len(argv) >= 2 and argv[1] == "selftest":
        with _connect() as conn:
            selftest(conn)
            conn.rollback()
        print("IDENTITY SELFTEST OK (rolled back, nothing stored)")
        return 0
    if len(argv) == 3 and argv[1] == "bootstrap":
        pw = _password("GHOST_BOOTSTRAP_PASSWORD", "new platform admin password: ")
        with _connect() as conn:
            bootstrap_platform_admin(conn, argv[2], pw)
        print("platform admin created: " + argv[2])
        return 0
    if len(argv) == 3 and argv[1] == "set-password":
        pw = _password("GHOST_NEW_PASSWORD", "new password for %s: " % argv[2])
        with _connect() as conn:
            set_password(conn, argv[2], pw, "cli")
        print("password changed: " + argv[2])
        return 0
    if len(argv) == 4 and argv[1] == "create-tenant":
        with _connect() as conn:
            create_tenant(conn, argv[2], argv[3], "cli")
        print("tenant created: " + argv[2])
        return 0
    if len(argv) == 3 and argv[1] == "add-operator":
        pw = _password("GHOST_NEW_PASSWORD", "password for %s: " % argv[2])
        with _connect() as conn:
            uid = create_user(conn, argv[2], pw, None, ["platform_admin"], "cli")      # platform operator: no tenant
            audit(conn, "operator_added", "cli", None, argv[2])
        print("platform operator created: " + argv[2])
        return 0
    if len(argv) == 5 and argv[1] == "add-user":
        pw = _password("GHOST_NEW_PASSWORD", "password for %s: " % argv[2])
        with _connect() as conn:
            create_user(conn, argv[2], pw, argv[3], [argv[4]], "cli")
        print("user created: " + argv[2])
        return 0
    if len(argv) == 3 and argv[1] in ("suspend-tenant", "reinstate-tenant", "offboard-tenant"):
        status = {"suspend-tenant": "suspended", "reinstate-tenant": "active", "offboard-tenant": "offboarded"}[argv[1]]
        try:
            with _connect() as conn:
                n = set_tenant_status(conn, argv[2], status, "cli")
        except ValueError as e:
            print("refused: " + str(e))
            return 1
        print("tenant %s is now %s (users disabled: %d)" % (argv[2], status, n))
        return 0
    if len(argv) == 4 and argv[1] == "set-user-status" and argv[3] in ("active", "disabled"):
        try:
            with _connect() as conn:
                u = conn.execute("SELECT user_id FROM users WHERE username=%s", (argv[2].strip().lower(),)).fetchone()
                if u is None:
                    print("refused: unknown user")
                    return 1
                set_user_status(conn, u["user_id"], argv[3], "cli")
        except ValueError as e:
            print("refused: " + str(e))
            return 1
        print("user %s is now %s" % (argv[2], argv[3]))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
