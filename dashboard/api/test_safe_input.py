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


if __name__ == "__main__":
    unittest.main()
