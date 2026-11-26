import ast, os, types, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def seg(name):
    for x in TREE.body:
        if (isinstance(x, ast.FunctionDef) and x.name == name) or (isinstance(x, ast.Assign) and any(getattr(t, "id", None) == name for t in x.targets)):
            return ast.get_source_segment(SRC, x)
    raise AssertionError(name + " missing")
class T(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]; self.calls = []
        fake_time = types.SimpleNamespace(monotonic=lambda: self.now[0])
        class Dna:
            def check_masquerade(s, comm, parent, et, path):
                self.calls.append((comm, parent)); return {"masquerade_suspected": False, "n": len(self.calls)}
        self.ns = {"os": os, "time": fake_time, "_behavioral_dna": lambda: Dna()}
        exec("\n".join(seg(n) for n in ("_DNA_CHECK_CACHE", "_DNA_CHECK_TTL", "_DNA_CHECK_LOCK", "_dna_check_cached")), self.ns)
    def test_same_pair_other_path_and_event_type_hits_cache(self):
        f = self.ns["_dna_check_cached"]
        a = f("dockerd", "systemd", "open", "/a"); b = f("dockerd", "systemd", "write", "/zzz")
        self.assertEqual(len(self.calls), 1); self.assertEqual(a, b)
    def test_different_parent_is_a_different_check(self):
        f = self.ns["_dna_check_cached"]; f("svchost", "services", "", ""); f("svchost", "winword", "", "")
        self.assertEqual(len(self.calls), 2)
    def test_expires_after_ttl(self):
        f = self.ns["_dna_check_cached"]; f("a", "b", "", ""); self.now[0] += 59; f("a", "b", "", ""); self.assertEqual(len(self.calls), 1)
        self.now[0] += 2; f("a", "b", "", ""); self.assertEqual(len(self.calls), 2)
    def test_handler_goes_through_the_cache(self):
        s = ast.get_source_segment(SRC, next(n for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef) and n.name == "dna_check"))
        self.assertIn("_dna_check_cached(", s); self.assertNotIn("check_masquerade", s)
if __name__ == "__main__":
    unittest.main()
