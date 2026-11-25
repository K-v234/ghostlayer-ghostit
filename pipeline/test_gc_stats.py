import ast, gc, os, time, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def seg(name):
    for x in TREE.body:
        if (isinstance(x, ast.FunctionDef) and x.name == name) or (isinstance(x, ast.Assign) and any(getattr(t, "id", None) == name for t in x.targets)):
            return ast.get_source_segment(SRC, x)
    raise AssertionError(name + " missing")
class T(unittest.TestCase):
    def test_callback_counts_collections(self):
        ns = {"time": time}
        exec(seg("_GC_T") + "\n" + seg("_GC_ACC") + "\n" + seg("_gc_cb"), ns)
        gc.callbacks.append(ns["_gc_cb"]); self.addCleanup(gc.callbacks.remove, ns["_gc_cb"])
        gc.collect()
        self.assertGreaterEqual(ns["_GC_ACC"][2][0], 1)
        self.assertGreaterEqual(ns["_GC_ACC"][2][1], 0.0)
    def test_reporter_is_a_daemon_thread_behind_an_env_switch(self):
        seg("_gc_report_loop")
        self.assertIn("target=_gc_report_loop, daemon=True", SRC)
        self.assertIn('GHOST_GC_STATS", "1") == "1"', SRC)
if __name__ == "__main__":
    unittest.main()
