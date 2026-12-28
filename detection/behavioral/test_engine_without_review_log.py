"""The engine must still import and run when the optional review_log module is absent (28 Dec: detection crash-looped because the container lacked review_log.py).
Run: cd detection/behavioral && python3 -m unittest test_engine_without_review_log   (or from the repo root with PYTHONPATH=.)"""
import importlib, os, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


class Missing(unittest.TestCase):
    def test_import_survives_a_missing_review_log(self):
        code = ("import sys, importlib.abc\n"
                "class Block(importlib.abc.MetaPathFinder):\n"
                "    def find_spec(self, name, path, target=None):\n"
                "        if name.endswith('review_log'): raise ImportError('blocked for the test')\n"
                "sys.meta_path.insert(0, Block())\n"
                "from detection.behavioral import engine\n"
                "assert engine.review_log is None\n"
                "print('ok')\n")
        env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.path.join(ROOT, "detection"), GHOST_INTERNAL_SECRET="x")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertIn("ok", r.stdout, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
