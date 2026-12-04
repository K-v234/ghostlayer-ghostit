import ast, os, sys, types, unittest, threading
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def fn(name): return next(n for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef) and n.name == name)
def seg(n): return ast.get_source_segment(SRC, n)
class T(unittest.TestCase):
    def test_dna_check_uses_singleton(self):
        s = seg(fn("dna_check"))
        if "_dna_check_cached(" in s:
            self.assertIn("_behavioral_dna()", seg(fn("_dna_check_cached")))
        else:
            self.assertIn("_behavioral_dna()", s)
        self.assertNotIn("BehavioralDNA(", s)
        self.assertNotIn("sys.path.insert", s)
    def test_cortex_contribute_keeps_all_stages_without_per_call_cortex(self):
        s = seg(fn("cortex_contribute"))
        self.assertIn("_cortex_singleton()", s)
        self.assertNotIn("compute_risk", s)
        self.assertNotIn("Cortex()", s)
        for need in ("check_curiosity", "observe_world_model", "decide_and_act", "CortexContribution"):
            self.assertIn(need, s)
    def test_singleton_built_once_under_threads(self):
        built = []
        class FakeCortex:
            def __init__(self): built.append(1)
        mod = types.ModuleType("cortex"); mod.Cortex = FakeCortex
        old = sys.modules.get("cortex"); sys.modules["cortex"] = mod
        self.addCleanup(lambda: sys.modules.__setitem__("cortex", old) if old else sys.modules.pop("cortex", None))
        ns = {"os": os}
        exec("_CORTEX_SINGLETON = None\n_CORTEX_INIT_LOCK = __import__('threading').Lock()\n" + seg(fn("_cortex_singleton")), ns)
        ts = [threading.Thread(target=ns["_cortex_singleton"]) for _ in range(16)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(built), 1)
        self.assertIs(ns["_cortex_singleton"](), ns["_cortex_singleton"]())
if __name__ == "__main__":
    unittest.main()
