"""WI-SEC-01: a broken tool must never read as clean."""
import json, os, shutil, subprocess, sys, tempfile, unittest
G = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_gate.py")


def gate(*args, path=None):
    env = dict(os.environ)
    if path is not None:
        env["PATH"] = path
    return subprocess.run([sys.executable, G, *args], capture_output=True, text=True, env=env)


HAVE = shutil.which("bandit") is not None


class Gate(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.bl = os.path.join(self.d, "b.json")

    def code(self, text):
        p = os.path.join(self.d, "t.py")
        open(p, "w").write(text)
        return p

    def test_missing_tool_is_a_failure_not_clean(self):
        r = gate("bandit", "--baseline", self.bl, "--", self.d, path=self.d)
        self.assertEqual(r.returncode, 3)
        self.assertIn("TOOL FAILURE", r.stdout)

    @unittest.skipUnless(HAVE, "bandit not installed here; the security job runs these")
    def test_unreadable_target_is_a_failure(self):
        r = gate("bandit", "--baseline", self.bl, "--", "/no/such/dir")
        self.assertIn(r.returncode, (3,))   # bandit exits non-0/1 or prints no results

    @unittest.skipUnless(HAVE, "bandit not installed here; the security job runs these")
    def test_new_high_finding_blocks_then_baseline_accepts_it(self):
        p = self.code("import subprocess\nsubprocess.call('ls', shell=True)\nimport hashlib\nhashlib.md5(b'x')\n")
        r = gate("bandit", "--baseline", self.bl, "--", p)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("NEW", r.stdout)
        sar = os.path.join(self.d, "o.sarif")
        gate("bandit", "--baseline", self.bl, "--update-baseline", "--", p)
        r = gate("bandit", "--baseline", self.bl, "--sarif", sar, "--", p)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(json.load(open(sar))["version"], "2.1.0")

    @unittest.skipUnless(HAVE, "bandit not installed here; the security job runs these")
    def test_clean_code_is_clean(self):
        r = gate("bandit", "--baseline", self.bl, "--", self.code("x = 1\n"))
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
