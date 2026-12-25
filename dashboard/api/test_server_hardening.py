"""UI-01 / UI-03 / UI-04 through the real FastAPI app. Skipped where the server's own dependencies are not installed."""
import os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
for p in (HERE, os.path.join(ROOT, "playbooks"), os.path.join(ROOT, "db"), os.path.join(ROOT, "pipeline"), ROOT):
    if p not in sys.path:
        sys.path.append(p)
os.environ["GHOST_ALERT_WEBHOOK_TOKEN"] = "unit-test-token"
try:
    import server
    from fastapi.testclient import TestClient
    HAVE = True
except Exception:       # pragma: no cover
    HAVE = False


@unittest.skipUnless(HAVE, "dashboard server dependencies not installed")
class Server(unittest.TestCase):
    def setUp(self):
        self.c = TestClient(server.app)

    def test_webhook_failure_is_visible(self):
        good = {"Authorization": "Bearer unit-test-token"}
        body = {"alerts": [{"status": "firing", "labels": {"alertname": "x"}}]}
        orig = server.alert_log.append
        try:
            server.alert_log.append = lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))
            r = self.c.post("/api/alerts/grafana", json=body, headers=good)
            self.assertEqual(r.status_code, 503)           # Grafana sees the failure and retries
            server.alert_log.append = lambda *a, **k: None
            self.assertEqual(self.c.post("/api/alerts/grafana", json=body, headers=good).status_code, 200)
        finally:
            server.alert_log.append = orig

    def test_login_is_rate_limited_per_address(self):
        server._LOGIN_LIMIT = server.hardening.LoginLimiter(max_fail=3, window=60)
        class _Conn:
            def __enter__(s): return s
            def __exit__(s, *a): return False
        import identity
        orig_auth, orig_pg = identity.authenticate, server._pg
        identity.authenticate = lambda *a, **k: None
        server._pg = lambda: _Conn()
        try:
            codes = [self.c.post("/api/auth/login", json={"username": "u%d" % i, "password": "x"}).status_code for i in range(5)]
            self.assertEqual(codes, [401, 401, 401, 429, 429])
            r = self.c.post("/api/auth/login", json={"username": "u", "password": "x"})
            self.assertTrue(int(r.headers["retry-after"]) > 0)
        finally:
            identity.authenticate, server._pg = orig_auth, orig_pg

    def test_bad_cursor_is_refused_before_any_query(self):
        tok = "t" * 64
        server._SESSIONS[tok] = server.authz.session_record({"username": "u", "user_id": 1, "tenant_id": "t1", "roles": ["analyst"], "permissions": ["alerts:read"]}, server.datetime.now(server.timezone.utc) + server.SESSION_TTL)
        r = self.c.get("/api/alerts?before=1;drop", headers={"Authorization": "Bearer " + tok})
        self.assertEqual(r.status_code, 400)

    def test_no_cors_headers_by_default(self):
        r = self.c.get("/api/health", headers={"Origin": "https://evil.example"})
        self.assertNotIn("access-control-allow-origin", r.headers)


if __name__ == "__main__":
    unittest.main()
