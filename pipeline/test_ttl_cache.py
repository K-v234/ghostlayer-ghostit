"""Stdlib-only test of the polled-route cache in server_v2.py (loads just those helpers, not the whole server)."""
import ast, os, threading, time, unittest

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()


def _load():
    keep = []
    for n in ast.parse(SRC).body:
        if isinstance(n, ast.FunctionDef) and n.name == "_ttl_cached":
            keep.append(n)
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") in ("_TTL_CACHE", "_TTL_LOCK") for t in n.targets):
            keep.append(n)
    ns = {"time": time, "threading": threading}
    exec(compile(ast.Module(keep, []), "ttl", "exec"), ns)
    return ns


class Ttl(unittest.TestCase):
    def setUp(self):
        self.ns = _load()
        self.calls = 0

    def fn(self):
        self.calls += 1
        return self.calls

    def test_second_call_within_ttl_is_cached(self):
        c = self.ns["_ttl_cached"]
        self.assertEqual(c(("k",), 5.0, self.fn), 1)
        self.assertEqual(c(("k",), 5.0, self.fn), 1)
        self.assertEqual(self.calls, 1)

    def test_recomputes_after_ttl(self):
        c = self.ns["_ttl_cached"]
        c(("k",), 0.05, self.fn); time.sleep(0.08)
        self.assertEqual(c(("k",), 0.05, self.fn), 2)

    def test_keys_are_independent(self):
        c = self.ns["_ttl_cached"]
        c(("alerts", 10), 5.0, self.fn); c(("alerts", 20), 5.0, self.fn)
        self.assertEqual(self.calls, 2)

    def test_exceptions_are_not_cached(self):
        c = self.ns["_ttl_cached"]
        def boom():
            self.calls += 1
            raise RuntimeError("x")
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                c(("e",), 5.0, boom)
        self.assertEqual(self.calls, 2)

    def test_cache_is_bounded(self):
        c = self.ns["_ttl_cached"]
        for i in range(600):
            c(("k", i), 60.0, lambda: 1)
        self.assertLess(len(self.ns["_TTL_CACHE"]), 300)

    def test_the_three_polled_routes_use_it(self):
        for needle in ('_ttl_cached(("stats",)', '_ttl_cached(("alerts", limit)', '_ttl_cached(("topd", limit)'):
            self.assertIn(needle, SRC)


if __name__ == "__main__":
    unittest.main()
