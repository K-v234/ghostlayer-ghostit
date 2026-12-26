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


class Parsers(unittest.TestCase):
    def fake(self, name, out, rc=0):
        d = tempfile.mkdtemp()
        f = os.path.join(d, name)
        open(f, "w").write("#!/bin/sh\ncat <<'EOF'\n" + out + "\nEOF\nexit %d\n" % rc)
        os.chmod(f, 0o755)
        return d

    def test_npm_error_json_is_a_tool_failure_not_clean(self):
        d = self.fake("npm", json.dumps({"error": {"code": "ENOLOCK"}}), 1)
        r = gate("npm-audit", "--baseline", os.path.join(d, "b.json"), "--", path=d + ":/bin:/usr/bin:" + os.path.dirname(sys.executable))
        self.assertEqual(r.returncode, 3, r.stdout)

    def test_npm_high_blocks_and_clean_passes(self):
        bad = {"vulnerabilities": {"left-pad": {"severity": "high", "range": "<2"}}, "metadata": {}}
        d = self.fake("npm", json.dumps(bad), 1)
        self.assertEqual(gate("npm-audit", "--baseline", os.path.join(d, "b.json"), "--", path=d + ":/bin:/usr/bin:" + os.path.dirname(sys.executable)).returncode, 1)
        d = self.fake("npm", json.dumps({"vulnerabilities": {}, "metadata": {}}), 0)
        self.assertEqual(gate("npm-audit", "--baseline", os.path.join(d, "b.json"), "--", path=d + ":/bin:/usr/bin:" + os.path.dirname(sys.executable)).returncode, 0)

    def test_cargo_vulnerability_blocks_garbage_is_failure(self):
        bad = {"vulnerabilities": {"list": [{"advisory": {"id": "RUSTSEC-1", "title": "t"}, "package": {"name": "x"}}]}}
        d = self.fake("cargo", json.dumps(bad), 1)
        self.assertEqual(gate("cargo-audit", "--baseline", os.path.join(d, "b.json"), "--", path=d + ":/bin:/usr/bin:" + os.path.dirname(sys.executable)).returncode, 1)
        d = self.fake("cargo", "not json", 0)
        self.assertEqual(gate("cargo-audit", "--baseline", os.path.join(d, "b.json"), "--", path=d + ":/bin:/usr/bin:" + os.path.dirname(sys.executable)).returncode, 3)


if __name__ == "__main__":
    unittest.main()
