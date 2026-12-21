import sys, unittest
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.testclient import TestClient
import ghostcore, authz
P = ["alerts:read", "incidents:read", "endpoints:read", "audit:read"]
SESS = {"ten": {"username": "b", "user_id": "u1", "tenant_id": "acme", "permissions": P},
        "ten2": {"username": "e", "user_id": "u2", "tenant_id": "other", "permissions": P},
        "viewer": {"username": "v", "user_id": "u3", "tenant_id": "acme", "permissions": ["alerts:read"]},
        "op": {"username": "o", "user_id": "u4", "tenant_id": None, "permissions": ["tenants:manage", "federated:read", "healing:operate"]},
        "op0": {"username": "o0", "user_id": "u5", "tenant_id": None, "permissions": []},
        "legacy": {"username": "admin", "customer_id": "_all_"}}
bearer = HTTPBearer(auto_error=False)
def verify(c: HTTPAuthorizationCredentials = Depends(bearer)):
    if not c or c.credentials not in SESS: raise HTTPException(401)
    return SESS[c.credentials]
class Cur:
    def __init__(s, log): s.log = log
    def execute(s, q, a=()):
        s.log.append((q, tuple(a))); return s
    rowcount = 0
    def fetchall(s): return []
    def fetchone(s): return None
class PG:
    log = []
    def __enter__(s): return Cur(PG.log)
    def __exit__(s, *a): return False
ALERTS = [{"id": i, "customer_id": "acme" if i % 2 else "other", "score": 50} for i in range(1, 21)]
class T(unittest.TestCase):
    @classmethod
    def setUpClass(c):
        app = FastAPI()
        app.include_router(ghostcore.build_router(verify, PG, lambda n, t=None: list(ALERTS), lambda r, t: authz.filter_alerts(r, t, set()), poll=0.01, ch=object()))
        c.c = TestClient(app)
    def g(s, p, who): return s.c.get(p, headers={"Authorization": "Bearer " + who})
    def test_deny(s):
        data = ("/api/v2/alerts", "/api/v2/endpoints", "/api/v2/compliance/overview", "/api/v2/incidents/x/alerts", "/api/v2/stream",
                "/api/v2/events/1", "/api/v2/investigation/graph?alert_id=1", "/api/v2/investigation/timeline?alert_id=1",
                "/api/v2/endpoints/vm/profile", "/api/v2/healing/overview", "/api/v2/fl/overview")
        for who in ("legacy", "op0"):
            for p in data: s.assertEqual(s.g(p, who).status_code, 403, (who, p))
        for p in ("/api/v2/endpoints", "/api/v2/compliance/overview", "/api/v2/healing/overview"):
            s.assertEqual(s.g(p, "viewer").status_code, 403, p)
        s.assertEqual(s.g("/api/v2/alerts", "none").status_code, 401)
    def test_tenant(s):
        r = s.g("/api/v2/alerts", "ten").json()
        s.assertTrue(r["items"] and all(a["customer_id"] == "acme" for a in r["items"]))
        s.assertEqual(s.g("/api/v2/alerts", "viewer").status_code, 200)
        PG.log.clear(); s.assertEqual(s.g("/api/v2/endpoints", "ten").status_code, 200)
        s.assertEqual(PG.log[-1][1], ("acme",))
        PG.log.clear(); s.assertEqual(s.g("/api/v2/compliance/overview", "ten2").status_code, 200)
        s.assertTrue(all(a == ("other",) for q, a in PG.log if a))
        s.assertEqual(s.g("/api/v2/endpoints/vm/profile?tenant=acme", "ten2").status_code in (200, 404), True)
        s.assertEqual(PG.log[-1][1][0], "other")
    def test_operator(s):
        s.assertEqual(s.g("/api/v2/me", "op").json()["role"], "operator")
        s.assertEqual(s.g("/api/v2/me", "legacy").json()["role"], "tenant")
        for p in ("/api/v2/alerts", "/api/v2/endpoints", "/api/v2/compliance/overview", "/api/v2/stream"):
            s.assertEqual(s.g(p, "op").status_code, 403, p)
        s.assertEqual(s.g("/api/v2/healing/overview", "op").status_code, 200)
        s.assertEqual(s.g("/api/v2/fl/overview", "op").status_code, 200)
        s.assertEqual(s.c.post("/api/v2/healing/recoveries/00000000-0000-0000-0000-000000000001/decision", json={"decision": "approve"},
                               headers={"Authorization": "Bearer ten"}).status_code, 403)
if __name__ == "__main__":
    unittest.main()
