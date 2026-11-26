import ast, asyncio, os, time, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def seg(name):
    for x in TREE.body:
        if (isinstance(x, (ast.FunctionDef, ast.ClassDef)) and x.name == name) or (isinstance(x, ast.Assign) and any(getattr(t, "id", None) == name for t in x.targets)):
            return ast.get_source_segment(SRC, x)
    raise AssertionError(name + " missing")
class T(unittest.TestCase):
    def setUp(self):
        self.ns = {"time": time}
        exec("\n".join(seg(n) for n in ("_RT_ACC", "_RT_LOCK", "_rt_record", "_RouteTimer")), self.ns)
    def run_app(self, scope, fail=False):
        async def inner(s, r, send):
            await asyncio.sleep(0.01)
            if fail: raise RuntimeError("boom")
        t = self.ns["_RouteTimer"](inner)
        return asyncio.run(t(scope, None, None))
    def test_http_request_is_counted_with_its_time(self):
        self.run_app({"type": "http", "path": "/x"})
        n, secs = self.ns["_RT_ACC"]["/x"]
        self.assertEqual(n, 1); self.assertGreaterEqual(secs, 0.009)
    def test_non_http_scopes_are_not_recorded(self):
        self.run_app({"type": "lifespan"}); self.assertEqual(self.ns["_RT_ACC"], {})
    def test_errors_are_recorded_and_reraised(self):
        with self.assertRaises(RuntimeError): self.run_app({"type": "http", "path": "/e"}, fail=True)
        self.assertEqual(self.ns["_RT_ACC"]["/e"][0], 1)
    def test_path_cardinality_is_capped(self):
        for i in range(250): self.ns["_rt_record"]("/p/%d" % i, 0.001)
        self.assertLessEqual(len(self.ns["_RT_ACC"]), 201); self.assertIn("(other)", self.ns["_RT_ACC"])
    def test_installed_behind_env_switch(self):
        self.assertIn("app.add_middleware(_RouteTimer)", SRC); self.assertIn('GHOST_ROUTE_STATS", "1") == "1"', SRC)
if __name__ == "__main__":
    unittest.main()
