"""python3 deception/canary/test_alerts.py (stdlib only): durable path when a tenant is configured, keyed TCP send otherwise."""
import json, os, socket, sys, threading, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alerts


def serve():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); got = []
    def run():
        c, _ = srv.accept(); buf = b""
        while True:
            d = c.recv(65536)
            if not d: break
            buf += d
        got.append(buf); c.close(); srv.close()
    t = threading.Thread(target=run); t.start()
    return srv.getsockname()[1], got, t


A = lambda: alerts.CanaryAlert(token_id="t1", token_type="http", description="fake .env via HTTP", hit_by="1.2.3.4", hit_method="http_request", extra={})


class Fake:
    def __init__(self): self.sent = []
    def publish(self, e): self.sent.append(e)
    def service(self): pass


class T(unittest.TestCase):
    def setUp(self): os.environ.pop("GHOST_DECEPTION_TENANT", None)

    def test_tcp_fallback_first_line_is_the_api_key_then_one_json_event(self):
        port, got, t = serve()
        os.environ["GHOST_API_KEY"] = "test-key-123"
        alerts.AlertForwarder("127.0.0.1", port).send(A())
        t.join(5)
        first, second = got[0].split(b"\n")[:2]
        self.assertEqual(first, b"test-key-123")
        ev = json.loads(second)[0]
        self.assertEqual((ev["type"], ev["score"], ev["alert"], ev["canary_id"]), ("canary_hit", 100, True, "t1"))

    def test_durable_path_stamps_the_tenant_and_skips_the_socket(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"
        f = alerts.AlertForwarder("127.0.0.1", 1); f._pub = Fake()          # port 1: a socket send would fail
        f.send(A())
        e = f._pub.sent[0]
        self.assertEqual((e["customer_id"], e["type"], e["alert"], e["canary_id"]), ("acme", "canary_hit", True, "t1"))
        self.assertEqual(e["source_ts"], e["ts"])

    def test_broken_publisher_falls_back_to_the_socket(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"; os.environ["GHOST_API_KEY"] = "k"
        class Boom(Fake):
            def publish(self, e): raise RuntimeError("no broker client")
        port, got, t = serve()
        f = alerts.AlertForwarder("127.0.0.1", port); f._pub = Boom(); f.send(A()); t.join(5)
        self.assertTrue(got[0].startswith(b"k\n"))


if __name__ == "__main__":
    unittest.main()
