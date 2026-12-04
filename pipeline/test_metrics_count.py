import ast, os, unittest
SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()
TREE = ast.parse(SRC)
def fn(name):
    for n in ast.walk(TREE):
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    raise AssertionError(name)
class T(unittest.TestCase):
    def test_metrics_uses_the_cached_total(self):
        s = ast.get_source_segment(SRC, fn("metrics_endpoint"))
        self.assertIn("_legacy_total()", s)
        self.assertNotIn("FROM events_all", s)
    def test_legacy_total_is_cached(self):
        s = ast.get_source_segment(SRC, fn("_legacy_total"))
        self.assertIn("_LEGACY_TOTAL", s)
        self.assertIn("monotonic", s)
        self.assertIn("_LEGACY_LOCK", s)
        self.assertIn("GHOST_COUNT_TTL", s)
if __name__ == "__main__":
    unittest.main()
