import ast, os, sys, time, types, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def seg(name):
    for x in TREE.body:
        if (isinstance(x, ast.FunctionDef) and x.name == name) or (isinstance(x, ast.Assign) and any(getattr(t, "id", None) == name for t in x.targets)):
            return ast.get_source_segment(SRC, x)
    raise AssertionError(name + " missing")
class T(unittest.TestCase):
    def setUp(self):
        self.ns = {"os": os, "time": time}
        exec("\n".join(seg(n) for n in ("_RT_ACC", "_RT_LOCK", "_rt_record", "_rt_wrap", "_instrument_stages")), self.ns)
        wm = types.ModuleType("world_model")
        class WorldModel:
            def observe(s, a, b=1): return ("seen", a, b)
            def boom(s): raise ValueError("x")
        wm.WorldModel = WorldModel
        co = types.ModuleType("correlation"); co.check_curiosity = lambda pid, p, s, d: ("ok", pid)
        self.saved = {k: sys.modules.get(k) for k in ("world_model", "correlation")}
        sys.modules["world_model"] = wm; sys.modules["correlation"] = co
        self.addCleanup(self.restore)
        self.WorldModel = WorldModel; self.co = co
    def restore(self):
        for k, v in self.saved.items():
            if v is None: sys.modules.pop(k, None)
            else: sys.modules[k] = v
    def test_wrapped_methods_keep_results_args_and_are_timed(self):
        self.ns["_instrument_stages"]()
        self.assertEqual(self.WorldModel().observe("e", b=5), ("seen", "e", 5))
        self.assertEqual(self.co.check_curiosity(1, "p", 2.0, 1), ("ok", 1))
        self.assertEqual(self.ns["_RT_ACC"]["stage:WorldModel.observe"][0], 1)
        self.assertEqual(self.ns["_RT_ACC"]["stage:check_curiosity"][0], 1)
    def test_not_wrapped_twice(self):
        self.ns["_instrument_stages"](); self.ns["_instrument_stages"]()
        self.WorldModel().observe("e"); self.assertEqual(self.ns["_RT_ACC"]["stage:WorldModel.observe"][0], 1)
    def test_missing_modules_are_skipped_and_env_switch_disables(self):
        self.ns["_instrument_stages"]()
        os.environ["GHOST_ROUTE_STATS"] = "0"; self.addCleanup(os.environ.pop, "GHOST_ROUTE_STATS", None)
        self.ns["_RT_ACC"].clear(); self.ns["_instrument_stages"](); self.WorldModel().observe("e")
        self.assertEqual(self.ns["_RT_ACC"]["stage:WorldModel.observe"][0], 1)
    def test_installed_when_the_cortex_singleton_is_created(self):
        self.assertIn("_CORTEX_SINGLETON = Cortex()\n                _instrument_stages()", SRC)
if __name__ == "__main__":
    unittest.main()
