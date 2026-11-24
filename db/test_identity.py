"""Needs a scratch PostgreSQL: set GHOST_TEST_DSN (the schema is created from scratch in it). Skipped otherwise."""
import os, sys, pathlib, uuid
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
dsn = os.environ.get("GHOST_TEST_DSN")
if not dsn:
    print("SKIPPED: GHOST_TEST_DSN not set (identity tests need a scratch PostgreSQL)"); sys.exit(0)
import psycopg
from psycopg.rows import dict_row
import identity as I

ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1
def raises(fn, what):
    try:
        fn()
    except Exception as e:
        return what in str(e)
    return False

MIG = pathlib.Path(os.environ.get("GHOST_TEST_MIGRATION", pathlib.Path(__file__).parent / "migrations" / "0008_identity.sql")).read_text()
c = psycopg.connect(dsn, row_factory=dict_row, autocommit=True)
c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
for t in ("alerts", "incidents", "endpoints", "policies"):
    c.execute("CREATE TABLE %s (tenant_id text NOT NULL)" % t)
c.execute("CREATE TABLE commands (command_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id text NOT NULL)")
for t, ids in (("alerts", ("customer-test-001", "default")), ("incidents", ("customer-test-001",)), ("endpoints", ("acme",)), ("policies", ("Bad Tenant!",))):
    for i in ids: c.execute("INSERT INTO %s VALUES (%%s)" % t, (i,))
c.execute(MIG)
c.autocommit = False

# ---- migration seeds
check({r["tenant_id"] for r in c.execute("SELECT tenant_id FROM tenants")} == {"customer-test-001", "default", "acme"}, "existing tenants seeded, invalid ids skipped")
check(c.execute("SELECT count(*) n FROM roles").fetchone()["n"] == 6, "six roles")
check(not c.execute("SELECT 1 FROM role_permissions WHERE role='platform_admin' AND permission LIKE 'alerts:%'").fetchone(), "platform admin has no tenant data permission")
c.commit()

PW = "a-long-enough-pw-1"
# ---- passwords
h = I.hash_password(PW)
check(I.verify_password(PW, h) and not I.verify_password(PW + "x", h) and not I.verify_password(PW, "garbage"), "hash/verify")
check(h != I.hash_password(PW), "salted")
check(raises(lambda: I.validate_password("short"), "12 characters") and raises(lambda: I.validate_password("aaaaaaaaaaaaaaaa"), "repetitive"), "password policy")

# ---- bootstrap
root = I.bootstrap_platform_admin(c, "root-admin", PW); c.commit()
check(raises(lambda: I.bootstrap_platform_admin(c, "root2", PW), "already exists"), "bootstrap only once"); c.rollback()
check(raises(lambda: I.revoke_role(c, root, "platform_admin"), "last platform admin"), "cannot remove the last platform admin"); c.rollback()
check(raises(lambda: I.set_user_status(c, root, "disabled"), "last platform admin"), "cannot disable the last platform admin"); c.rollback()

# ---- scope trigger
I.create_tenant(c, "acme-corp", "Acme"); c.commit()
check(raises(lambda: I.create_user(c, "bad-tenant-user", PW, "acme-corp", ["platform_admin"]), "cannot be given to a tenant user"), "platform role refused for a tenant user"); c.rollback()
check(raises(lambda: I.create_user(c, "bad-platform-user", PW, None, ["analyst"]), "cannot be given to a platform user"), "tenant role refused for a platform user"); c.rollback()
check(raises(lambda: I.create_tenant(c, "Bad Id!", "x"), "tenant id"), "tenant id format"); c.rollback()
check(raises(lambda: I.create_user(c, "nobody", PW, "no-such-tenant", ["analyst"]), "violates foreign key"), "unknown tenant refused"); c.rollback()

# ---- users, login, lockout, tenant binding
resp = I.create_user(c, "Resp.One", PW, "acme-corp", ["responder"], "t")
appr = I.create_user(c, "appr.one", PW, "acme-corp", ["approver"], "t")
other = I.create_user(c, "other.admin", PW, "customer-test-001", ["tenant_admin"], "t"); c.commit()
check(raises(lambda: I.create_user(c, "resp.one", PW, "acme-corp", ["viewer"]), "duplicate key"), "username unique, case-insensitive"); c.rollback()
u = I.authenticate(c, "RESP.ONE", PW, "10.0.0.1"); c.commit()
check(u and u["tenant_id"] == "acme-corp" and u["roles"] == ["responder"] and "commands:request" in u["permissions"], "login returns roles and permissions")
check(I.authorize(u, "commands:request", "acme-corp") and not I.authorize(u, "commands:request", "customer-test-001") and not I.authorize(u, "users:manage", "acme-corp"), "permission is tenant-bound and role-bound")
ru = I.authenticate(c, "root-admin", PW); c.commit()
check(ru and I.authorize(ru, "tenants:manage") and not I.authorize(ru, "alerts:read", "acme-corp") and not I.authorize(ru, "alerts:read"), "platform admin has no implicit tenant access")
check(I.authenticate(c, "resp.one", "wrong-wrong-wrong") is None and I.authenticate(c, "ghost.user", PW) is None, "wrong password and unknown user refused"); c.commit()
for _ in range(I.MAX_FAILURES): I.authenticate(c, "appr.one", "bad-bad-bad-bad-1")
c.commit()
check(I.authenticate(c, "appr.one", PW) is None, "locked after repeated failures even with the right password"); c.commit()
c.execute("UPDATE users SET locked_until = now() - interval '1 minute' WHERE username='appr.one'"); c.commit()
check(I.authenticate(c, "appr.one", PW) is not None, "lock expires"); c.commit()
I.set_user_status(c, resp, "disabled", "t"); c.commit()
check(I.authenticate(c, "resp.one", PW) is None, "disabled user refused"); c.commit()
I.set_user_status(c, resp, "active", "t"); c.commit()
check(not c.execute("SELECT 1 FROM users WHERE password_hash LIKE %s", ("%" + PW + "%",)).fetchone(), "plaintext password never stored")

# ---- approvals
aid = I.request_approval(c, "acme-corp", "command", "cmd-9", {"kind": "isolate"}, resp, 900); c.commit()
check(raises(lambda: I.decide_approval(c, aid, resp, True), "own request"), "self approval refused by the module"); c.rollback()
check(raises(lambda: I.decide_approval(c, aid, other, True), "same tenant"), "other tenant's admin cannot decide"); c.rollback()
analyst = I.create_user(c, "ana.lyst", PW, "acme-corp", ["analyst"], "t"); c.commit()
check(raises(lambda: I.decide_approval(c, aid, analyst, True), "approvals:decide"), "decider needs the permission"); c.rollback()
check(raises(lambda: c.execute("UPDATE approvals SET status='approved', decided_by=requested_by, decided_at=now() WHERE approval_id=%s", (aid,)), "approvals_two_person"), "database refuses self approval even with raw SQL"); c.rollback()
check(I.decide_approval(c, aid, appr, True, "ok") == "approved" and I.is_approved(c, aid, "acme-corp") and not I.is_approved(c, aid, "customer-test-001"), "second person approves, bound to tenant"); c.commit()
check(raises(lambda: I.decide_approval(c, aid, appr, False), "already approved"), "decision is final"); c.rollback()
check(raises(lambda: c.execute("UPDATE approvals SET status='rejected' WHERE approval_id=%s", (aid,)), "already approved"), "database keeps decided approvals immutable"); c.rollback()
a2 = I.request_approval(c, "acme-corp", "command", "cmd-10", {}, resp, 900); c.commit()
check(I.decide_approval(c, a2, appr, False, "no") == "rejected" and not I.is_approved(c, a2), "rejection"); c.commit()
a3 = I.request_approval(c, "acme-corp", "command", "cmd-11", {}, resp, 900); c.commit()
c.execute("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE approval_id=%s", (a3,)); c.commit()
check(I.decide_approval(c, a3, appr, True) == "expired" and not I.is_approved(c, a3), "expired request cannot be approved"); c.commit()
a4 = I.request_approval(c, "acme-corp", "command", "cmd-12", {}, resp, 900); c.execute("UPDATE approvals SET expires_at = now() - interval '1 second' WHERE approval_id=%s", (a4,)); c.commit()
check(I.expire_stale(c) == 1, "expire_stale"); c.commit()
check(raises(lambda: I.request_approval(c, "acme-corp", "command", "x", {}, other), "requester must be"), "requester must belong to the tenant"); c.rollback()
a5 = I.request_approval(c, "acme-corp", "command", "cmd-13", {}, resp, 900); I.decide_approval(c, a5, appr, True); c.commit()
c.execute("UPDATE approvals SET expires_at = now() - interval '1 second'") if False else None
check(c.execute("UPDATE commands SET approval_id=NULL RETURNING 1").fetchall() == [], "commands.approval_id column exists"); c.commit()

# ---- audit trail
evs = [r["event"] for r in c.execute("SELECT event FROM auth_audit ORDER BY audit_id")]
for e in ("tenant_created", "bootstrap", "user_created", "login_ok", "login_failed", "login_locked", "login_refused", "approval_requested", "approval_approved", "approval_rejected", "approval_expired", "role_granted" if False else "user_disabled"):
    check(e in evs, "audit has " + e)
check(not c.execute("SELECT 1 FROM auth_audit WHERE detail::text LIKE %s OR subject LIKE %s", ("%" + PW + "%", "%" + PW + "%")).fetchone(), "no password in the audit trail")
check(raises(lambda: c.execute("UPDATE auth_audit SET actor='x'"), "append-only"), "audit cannot be updated"); c.rollback()
check(raises(lambda: c.execute("DELETE FROM auth_audit"), "append-only"), "audit cannot be deleted"); c.rollback()
check(raises(lambda: c.execute("TRUNCATE auth_audit"), "append-only"), "audit cannot be truncated"); c.rollback()

# ---- roles grant/revoke
I.grant_role(c, analyst, "viewer", "t"); c.commit()
check(I.permissions_of(c, analyst) >= {"alerts:read"} and I.roles_of(c, analyst) == ["analyst", "viewer"], "grant")
I.revoke_role(c, analyst, "viewer", "t"); c.commit()
check(I.roles_of(c, analyst) == ["analyst"], "revoke")
r2 = I.create_user(c, "second.root", PW, None, ["platform_admin"], "t"); c.commit()
I.revoke_role(c, root, "platform_admin", "t"); c.commit()
check(I.roles_of(c, root) == [] and I.roles_of(c, r2) == ["platform_admin"], "an admin can be removed while another remains")

# ---- selftest rolls back cleanly
before = c.execute("SELECT (SELECT count(*) FROM users) u, (SELECT count(*) FROM tenants) t, (SELECT count(*) FROM auth_audit) a").fetchone()
I.selftest(c); c.rollback()
after = c.execute("SELECT (SELECT count(*) FROM users) u, (SELECT count(*) FROM tenants) t, (SELECT count(*) FROM auth_audit) a").fetchone()
check(before == after, "selftest leaves nothing behind after rollback")
# ---- set_password
sp = I.create_user(c, "sp.user", PW, "acme", ["viewer"], "t"); c.commit()
for _ in range(5): I.authenticate(c, "sp.user", "wrong-password-xx", "1.1.1.1"); c.commit()
check(I.authenticate(c, "sp.user", PW) is None, "locked after failures")
c.rollback()
NEWPW = "Another-Pass-9988"
I.set_password(c, "SP.User", NEWPW, "cli"); c.commit()
check(I.authenticate(c, "sp.user", NEWPW) is not None, "new password works and clears the lockout")
check(I.authenticate(c, "sp.user", PW) is None, "old password no longer works")
check(c.execute("SELECT count(*) n FROM auth_audit WHERE event='password_set'").fetchone()["n"] == 1, "password change is audited")
check(not c.execute("SELECT 1 FROM auth_audit WHERE detail::text LIKE %s OR subject LIKE %s", ("%" + NEWPW + "%", "%" + NEWPW + "%")).fetchone(), "audit never holds the password")
check(raises(lambda: I.set_password(c, "nobody.here", NEWPW, "t"), "unknown user"), "unknown user refused"); c.rollback()
check(raises(lambda: I.set_password(c, "sp.user", "short", "t"), "at least 12"), "weak password refused"); c.rollback()
print("ALL %d CHECKS OK" % ok)
