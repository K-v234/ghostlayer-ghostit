"""The legacy /rollback endpoint must stay disabled: GCRF is the only authority for defensive actions. Source-level test (parses
pipeline/server_v2.py; does not import it, so it needs no service dependencies)."""
import ast, os, unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")


def _rollback():
    tree = ast.parse(open(SRC, encoding="utf-8").read())
    fns = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "rollback"]
    if len(fns) != 1:
        raise AssertionError("exactly one rollback handler expected")
    return fns[0]


class RollbackDisabled(unittest.TestCase):
    def test_handler_returns_410_and_does_nothing_else(self):
        fn = _rollback()
        calls = [n for s in fn.body for n in ast.walk(s) if isinstance(n, ast.Call)]   # body only (the decorator is a call too)
        self.assertEqual([getattr(c.func, "id", getattr(c.func, "attr", "")) for c in calls], ["JSONResponse"])
        kw = {k.arg: k.value for k in calls[0].keywords}
        self.assertEqual(kw["status_code"].value, 410)

    def test_no_import_or_call_of_the_shadow_restore_module(self):
        src = open(SRC, encoding="utf-8").read()
        self.assertNotIn("ransomware_rollback", src.replace("causal-engine/ransomware_rollback.py is no longer imported", ""))
        self.assertNotIn("rollback_from_ransomware", src)
        self.assertNotIn("shutil.copy", src)


if __name__ == "__main__":
    unittest.main()
