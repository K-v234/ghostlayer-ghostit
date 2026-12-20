"""Tenant lifecycle test (suspend, reinstate, offboard) in one rolled-back transaction: nothing is stored.
Run in an image that has psycopg and can reach PostgreSQL: python /app/db/live_tenant_lifecycle.py (GHOST_PG_HOST and GHOST_PG_PASSWORD set)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import identity as I

ok = 0
def check(cond, msg):
    global ok
    assert cond, "FAIL: " + msg
    ok += 1
    print("PASS|" + msg)
def raises(fn):
    try: fn()
    except ValueError: return True
    return False

T = "zz-lifecycle-test"; U = "zz.lifecycle@example.test"; PW = "Zz-Lifecycle-Test-Passphrase-2026!"
with I._connect() as conn:
    I.create_tenant(conn, T, "Lifecycle test", "test")
    uid = I.create_user(conn, U, PW, T, ["viewer"], "test")
    st = lambda: conn.execute("SELECT status FROM tenants WHERE tenant_id=%s", (T,)).fetchone()["status"]
    check(I.authenticate(conn, U, PW) is not None, "a user of an active tenant can log in")
    n = I.set_tenant_status(conn, T, "suspended", "test")
    check(n == 1 and st() == "suspended", "suspending disables the tenant's users (1) and marks it suspended")
    check(I.authenticate(conn, U, PW) is None, "a user of a suspended tenant cannot log in")
    n = I.set_tenant_status(conn, T, "active", "test")
    check(n == 0 and st() == "active", "reinstating marks the tenant active and disables nobody")
    check(I.authenticate(conn, U, PW) is None, "reinstating does not re-enable users: login still refused")
    I.set_user_status(conn, uid, "active", "test")
    check(I.authenticate(conn, U, PW) is not None, "after the user is re-enabled login works again")
    I.set_tenant_status(conn, T, "offboarded", "test")
    check(st() == "offboarded", "offboarding marks the tenant offboarded")
    check(raises(lambda: I.set_tenant_status(conn, T, "active", "test")), "an offboarded tenant cannot be reinstated")
    check(raises(lambda: I.set_tenant_status(conn, "zz-no-such-tenant", "suspended", "test")), "an unknown tenant is refused")
    check(raises(lambda: I.set_tenant_status(conn, T, "deleted", "test")), "an invalid status is refused")
    for act in ("tenant_suspended", "tenant_reinstated", "tenant_offboarded"):
        c = conn.execute("SELECT count(*) AS c FROM auth_audit a WHERE a::text LIKE %s", ("%" + act + "%zz-lifecycle-test%",)).fetchone()["c"]
        check(c >= 1, "the change %s wrote an audit row" % act)
    conn.rollback()
print("RESULT: %d passed, 0 failed (rolled back, nothing stored)" % ok)
