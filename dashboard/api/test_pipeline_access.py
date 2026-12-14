import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fastapi import HTTPException                                        # noqa: E402

import pipeline_access as P                                              # noqa: E402

OP = {"username": "o", "user_id": "u1", "tenant_id": None, "permissions": ["tenants:manage"]}
OP_NOPERM = {"username": "o0", "user_id": "u2", "tenant_id": None, "permissions": []}
TEN = {"username": "t", "user_id": "u3", "tenant_id": "acme", "permissions": ["alerts:read", "incidents:read"]}
LEGACY = {"username": "admin", "customer_id": "_all_"}


def code(session, path, method="GET"):
    try:
        P.authorize(session, path, method)
        return 200
    except HTTPException as e:
        return e.status_code


class Access(unittest.TestCase):
    def test_operators_read_the_allowed_paths(self):
        for p in ("chains", "stats", "explain/123", "guided-action/R-005", "identity-risk", "timeline", "cortex", "insurance-report"):
            self.assertEqual(code(OP, p), 200, p)
        self.assertEqual(code(OP_NOPERM, "chains"), 200)

    def test_tenant_users_and_invalid_sessions_are_refused(self):
        for s in (TEN, LEGACY, None, {}):
            self.assertEqual(code(s, "chains"), 403)

    def test_rollback_is_gone_for_everyone(self):
        self.assertEqual(code(OP, "rollback", "POST"), 405)
        self.assertEqual(code(OP, "rollback"), 404)
        self.assertEqual(code(TEN, "rollback", "POST"), 403)

    def test_nothing_but_get(self):
        for m in ("POST", "PUT", "DELETE"):
            self.assertEqual(code(OP, "chains", m), 405)

    def test_paths_cannot_be_steered_to_another_route(self):
        for p in ("chains/../rollback", "chains/..", "chains//rollback", "chains/%2e%2e/rollback", "chains/.", "", "unknown", "/chains",
                  "chains/a b", "chains?x=1", "chains\\..\\rollback"):
            self.assertEqual(code(OP, p), 404, repr(p))


if __name__ == "__main__":
    unittest.main()
