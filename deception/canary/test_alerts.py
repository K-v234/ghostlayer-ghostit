"""python3 deception/canary/test_alerts.py (stdlib only): canary hits go to the durable topic path; with no tenant or a broken publisher the hit is logged at CRITICAL with the full event."""
import json, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alerts


A = lambda: alerts.CanaryAlert(token_id="t1", token_type="http", description="fake .env via HTTP", hit_by="1.2.3.4", hit_method="http_request", extra={})


class Fake:
    def __init__(self): self.sent = []
    def publish(self, e): self.sent.append(e)
    def service(self): pass


class T(unittest.TestCase):
    def setUp(self):
        os.environ.pop("GHOST_DECEPTION_TENANT", None); os.environ.pop("GHOST_DECEPTION_MACHINE", None)

    def test_durable_path_stamps_the_tenant(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"
        f = alerts.AlertForwarder(); f._pub = Fake()
        f.send(A())
        e = f._pub.sent[0]
        self.assertEqual((e["customer_id"], e["type"], e["score"], e["alert"], e["canary_id"]), ("acme", "canary_hit", 100, True, "t1"))
        self.assertEqual(e["source_ts"], e["ts"])

    def test_the_machine_id_comes_from_the_deployment_when_the_hit_has_none(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"; os.environ["GHOST_DECEPTION_MACHINE"] = "vm-test"
        f = alerts.AlertForwarder(); f._pub = Fake()
        f.send(A())
        self.assertEqual((f._pub.sent[0]["customer_id"], f._pub.sent[0]["machine_id"]), ("acme", "vm-test"))

    def test_no_tenant_logs_the_whole_event_at_critical(self):
        f = alerts.AlertForwarder(); f._pub = Fake()
        with self.assertLogs(alerts.log, level="CRITICAL") as cm:
            f.send(A())
        self.assertEqual(f._pub.sent, [])
        line = cm.output[0]
        self.assertIn("NOT DELIVERED", line)
        self.assertIn('"canary_id": "t1"', line)

    def test_broken_publisher_logs_the_whole_event_at_critical(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"
        class Boom(Fake):
            def publish(self, e): raise RuntimeError("no broker client")
        f = alerts.AlertForwarder(); f._pub = Boom()
        with self.assertLogs(alerts.log, level="CRITICAL") as cm:
            f.send(A())
        self.assertIn("NOT DELIVERED", cm.output[0])

    def test_alert_carries_machine_id(self):
        os.environ["GHOST_DECEPTION_TENANT"] = "acme"
        try:
            os.environ["GHOST_DECEPTION_MACHINE"] = "laptop-7"
            f = alerts.AlertForwarder(); f._pub = Fake()
            f.send(A())
            self.assertEqual(f._pub.sent[0]["machine_id"], "laptop-7")
            os.environ.pop("GHOST_DECEPTION_MACHINE")
            f = alerts.AlertForwarder(); f._pub = Fake()
            f.send(A())
            self.assertTrue(f._pub.sent[0]["machine_id"])
        finally:
            os.environ.pop("GHOST_DECEPTION_MACHINE", None)

    def test_no_pipeline_arguments_any_more(self):
        with self.assertRaises(TypeError):
            alerts.AlertForwarder("127.0.0.1", 9000)


if __name__ == "__main__":
    unittest.main()
