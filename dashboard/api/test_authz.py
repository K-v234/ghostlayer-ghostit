import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authz as Z
from fastapi import HTTPException

PLAT = {"username": "root", "user_id": "u1", "tenant_id": None, "permissions": ["tenants:manage", "healing:operate"]}
TEN = {"username": "bob", "user_id": "u2", "tenant_id": "acme", "permissions": ["alerts:read", "incidents:read"]}
LEGACY = {"username": "admin", "customer_id": "_all_"}


def code(fn, *a):
    try:
        fn(*a)
    except HTTPException as e:
        return e.status_code
    return None


class Authz(unittest.TestCase):
    def test_tenant_session(self):
        self.assertEqual(Z.require_tenant(TEN, "alerts:read"), "acme")
        self.assertEqual(code(Z.require_tenant, TEN, "endpoints:read"), 403)            # lacks the permission
        self.assertFalse(Z.is_platform(TEN))

    def test_platform_has_no_tenant_access(self):
        self.assertEqual(code(Z.require_tenant, PLAT, "alerts:read"), 403)
        self.assertEqual(code(Z.require_tenant, PLAT, "tenants:manage"), 403)             # even a permission it holds
        self.assertTrue(Z.is_platform(PLAT))
        self.assertIsNone(Z.require_platform(PLAT, "tenants:manage"))
        self.assertEqual(code(Z.require_platform, PLAT, "federated:read"), 403)           # not granted

    def test_tenant_cannot_use_platform_actions(self):
        self.assertEqual(code(Z.require_platform, TEN, "tenants:manage"), 403)
        t2 = dict(TEN, permissions=["tenants:manage"])
        self.assertEqual(code(Z.require_platform, t2, "tenants:manage"), 403)

    def test_legacy_and_empty_sessions_fail_closed(self):
        for s in (LEGACY, {}, None, {"username": "x", "tenant_id": "acme", "permissions": ["alerts:read"]}):
            self.assertEqual(code(Z.require_tenant, s, "alerts:read"), 403, s)
            self.assertEqual(code(Z.require_platform, s, "tenants:manage"), 403, s)
            self.assertFalse(Z.is_platform(s))
            self.assertIsNone(Z.tenant_of(s))

    def test_session_record(self):
        r = Z.session_record({"username": "bob", "user_id": "u2", "tenant_id": "acme", "roles": ["analyst"], "permissions": {"b", "a"}}, "E")
        self.assertEqual(r, {"username": "bob", "user_id": "u2", "tenant_id": "acme", "roles": ["analyst"], "permissions": ["a", "b"], "expires": "E"})
        import json
        json.dumps({k: v for k, v in r.items() if k != "expires"})                       # must survive the JSON session file

    def test_alert_attribution(self):
        eps = {"vm-a"}
        rows = [{"id": 1, "customer_id": "acme"}, {"id": 2, "customer_id": "other"}, {"id": 3, "machine_id": "vm-a"},
                {"id": 4, "machine_id": "vm-b"}, {"id": 5}, {"id": 6, "customer_id": "", "machine_id": ""},
                {"id": 7, "customer_id": "other", "machine_id": "vm-a"}]
        self.assertEqual([a["id"] for a in Z.filter_alerts(rows, "acme", eps)], [1, 3])
        self.assertEqual(Z.filter_alerts(rows, "acme", set()), [rows[0]])               # no endpoints known: only explicit ids
        self.assertEqual(Z.filter_alerts([], "acme", eps), [])


if __name__ == "__main__":
    unittest.main()
