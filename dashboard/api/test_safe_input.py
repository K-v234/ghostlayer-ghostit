import ast, os, re, unittest
import safe_input as s

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "server.py")).read()


class SafeInput(unittest.TestCase):
    def test_to_int(self):
        self.assertEqual(s.to_int("12"), 12)
        self.assertEqual(s.to_int(7.9), 7)
        for bad in (None, "abc", "1e5", [1], {"a": 1}, float("nan"), float("inf"), "9" * 5000):
            self.assertEqual(s.to_int(bad), 0, repr(bad)[:30])
        self.assertEqual(s.to_int(-5), 0)
        self.assertEqual(s.to_int(10**12), 10**9)

    def test_lists(self):
        self.assertEqual(s.str_list(["a", 1, None, "b"]), ["a", "b"])
        self.assertEqual(s.str_list("abc"), [])
        self.assertEqual(len(s.str_list(["x"] * 500)), 64)
        self.assertEqual(s.dict_list([{"a": 1}, 3, "x", {}], 10), [{"a": 1}, {}])
        self.assertEqual(s.dict_list({"a": 1}, 10), [])
        self.assertEqual(len(s.dict_list([{}] * 1000, s.MAX_ALERTS)), s.MAX_ALERTS)

    def test_server_is_wired(self):
        ast.parse(SRC)
        self.assertIn("import safe_input", SRC)
        self.assertIn("safe_input.MAX_WEBHOOK_BYTES", SRC)
        self.assertIn("(len(_SESSIONS) if _scope(session) is None else None)", SRC)
        self.assertIsNone(re.search(r"(?<![A-Za-z_.])int\(chain\.get", SRC))
        self.assertNotIn("request.json()\n    alerts", SRC)
        self.assertIn("safe_input.tenant_alert_filter", SRC)
        self.assertIn("dash_cache.cached", SRC)
        for old in ("_fetch_alerts(limit)", "_fetch_alerts(50)", "_fetch_alerts(500)"):
            self.assertNotIn(old, SRC)


class TenantFilter(unittest.TestCase):
    def test_with_endpoints(self):
        f = s.tenant_alert_filter("acme", {"m2", "m1"})
        self.assertEqual(f, " AND (customer_id = 'acme' OR (customer_id = '' AND machine_id IN ('m1', 'm2')))")

    def test_without_endpoints(self):
        self.assertEqual(s.tenant_alert_filter("acme", set()), " AND customer_id = 'acme'")

    def test_injection_is_refused(self):
        self.assertIsNone(s.tenant_alert_filter("a' OR 1=1 --", {"m1"}))
        self.assertIsNone(s.tenant_alert_filter("acme\n", {"m1"}))
        self.assertIsNone(s.tenant_alert_filter(None, {"m1"}))
        f = s.tenant_alert_filter("acme", {"ok-1", "bad'id", "x y", "", "ok.2"})
        self.assertIn("'ok-1'", f); self.assertIn("'ok.2'", f)
        for bad in ("bad'id", "x y"):
            self.assertNotIn(bad, f)

    def test_cap(self):
        ids = {"m%04d" % i for i in range(900)}
        self.assertEqual(s.tenant_alert_filter("acme", ids, cap=500).count("'m0"), 500)


if __name__ == "__main__":
    unittest.main()
