import ast, os, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def seg(name):
    for x in TREE.body:
        if (isinstance(x, ast.FunctionDef) and x.name == name) or (isinstance(x, ast.Assign) and any(getattr(t, "id", None) == name for t in x.targets)):
            return ast.get_source_segment(SRC, x)
    raise AssertionError(name + " missing")
class T(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def orig(database=":memory:", *a, **k):
            self.calls.append((database, a, k)); return len(self.calls)
        self.ns = {}
        exec("\n".join(seg(n) for n in ("_DUCK_KEEPERS", "_DUCK_KEEP_LOCK", "_duck_keep_open")), self.ns)
        self.connect = self.ns["_duck_keep_open"](orig)
    def test_first_connect_opens_a_keeper_then_the_requested_connection(self):
        r = self.connect("/x.duckdb")
        self.assertEqual(len(self.calls), 2); self.assertEqual(r, 2); self.assertIn("/x.duckdb", self.ns["_DUCK_KEEPERS"])
    def test_later_connects_reuse_the_keeper(self):
        self.connect("/x.duckdb"); self.connect("/x.duckdb"); self.assertEqual(len(self.calls), 3)
        self.assertEqual(len(self.ns["_DUCK_KEEPERS"]), 1)
    def test_memory_options_and_urls_pass_through(self):
        self.connect(); self.connect(":memory:"); self.connect("/y.duckdb", read_only=True); self.connect("/y.duckdb", False); self.connect("md:cloud")
        self.assertEqual(len(self.calls), 5); self.assertEqual(self.ns["_DUCK_KEEPERS"], {})
        self.assertEqual(self.calls[2], ("/y.duckdb", (), {"read_only": True}))
    def test_keeper_count_is_capped(self):
        for i in range(70): self.connect("/f%d.duckdb" % i)
        self.assertEqual(len(self.ns["_DUCK_KEEPERS"]), 64)
    def test_installed_behind_env_switch_and_only_once(self):
        self.assertIn("_duckdb.connect = _duck_keep_open(_duckdb.connect)", SRC)
        self.assertIn('GHOST_DUCK_KEEPERS", "1") == "1"', SRC); self.assertIn("_keeps_open", SRC)
if __name__ == "__main__":
    unittest.main()
