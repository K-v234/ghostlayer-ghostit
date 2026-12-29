"""Static and behavioural checks of the Windows lab workloads (scripts/lab/windows_workloads). The PowerShell, cmd and VBScript files cannot run on the CI machine:
what is checked here is what can be (hashes, safety rules, that every catalogue scenario has a workload, that the python workloads do what they say). The real test is
`capture_windows.ps1 -SelfTest` on a Windows PC."""
import hashlib
import json
import os
import py_compile
import re
import socket
import subprocess
import sys
import tempfile
import unittest

from model_pipeline.gie import family_eval as F

LAB = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "lab")
WL = os.path.join(LAB, "windows_workloads")
RUNNER = open(os.path.join(LAB, "capture_windows.ps1"), encoding="ascii").read()
EXT = {"cmd": "cmd", "wsh": "vbs", "python": "py"}


def files():
    return sorted(os.path.join(WL, f) for f in os.listdir(WL))


class Manifest(unittest.TestCase):
    def test_manifest_matches_the_files(self):
        listed = {}
        for ln in open(os.path.join(LAB, "WINDOWS_MANIFEST.sha256")):
            h, rel = ln.split()
            listed[rel] = h
        expect = ["baseline_windows.ps1", "capture_windows.ps1", "fetch_lab_scripts.ps1", "send_logs.ps1"] + ["windows_workloads/" + f for f in sorted(os.listdir(WL))]
        self.assertEqual(sorted(listed), sorted(expect), "run scripts/lab/build_windows_manifest.sh")
        for rel, h in listed.items():
            self.assertEqual(hashlib.sha256(open(os.path.join(LAB, rel), "rb").read()).hexdigest(), h, "%s changed: run scripts/lab/build_windows_manifest.sh" % rel)


class Safety(unittest.TestCase):
    def test_only_ascii(self):
        for f in files() + [os.path.join(LAB, n) for n in ("capture_windows.ps1", "baseline_windows.ps1", "fetch_lab_scripts.ps1")]:
            open(f, encoding="ascii").read()

    def test_every_external_workload_checks_the_lab_marker_first(self):
        for f in files():
            if f.endswith((".cmd", ".vbs", ".py")):
                text = open(f).read()
                self.assertIn(".glmarker", text, f)
                self.assertLess(text.index(".glmarker"), min([text.index(w) for w in ("del ", "rd ", "DeleteFile", "os.remove", "rmtree", "os.rename", "MoveFile", "ren ") if w in text] or [10 ** 9]), f)

    def test_deletes_only_inside_the_lab_folder(self):
        for f in files():
            for ln in open(f).read().splitlines():
                if re.match(r"\s*(del|rd|rmdir)\b", ln, re.I):
                    self.assertTrue(re.search(r"%GL_WORK%|%D%|%F%", ln), "%s: %s" % (f, ln))
                if "rmtree" in ln or "os.remove" in ln or "DeleteFile" in ln:
                    self.assertTrue(re.search(r"\bw\b|\bd\b|\blog\b|\bf\b|\bp\b", ln), "%s: %s" % (f, ln))

    def test_nothing_reaches_beyond_this_pc(self):
        for f in files():
            text = open(f).read()
            for bad in ("http://1", "https://", "ftp:", "\\\\", "DownloadFile", "Invoke-WebRequest", "bitsadmin"):
                self.assertNotIn(bad, text.replace("http://%GL_ADDR%", ""), "%s mentions %s" % (f, bad))

    def test_runner_hides_what_a_job_does_from_its_command_line(self):
        self.assertIn("function Neutral", RUNNER)
        self.assertIn("Neutral $name $ext", RUNNER)
        self.assertIn('-Leaf) -ne "ghostlab"', RUNNER)             # the clean-up only ever runs inside a folder called ghostlab with a marker
        self.assertIn(".glmarker", RUNNER)

    def test_python_workloads_compile(self):
        for f in files():
            if f.endswith(".py"):
                py_compile.compile(f, cfile=os.path.join(tempfile.mkdtemp(), "x.pyc"), doraise=True)


class Coverage(unittest.TestCase):
    def setUp(self):
        self.ext = json.load(open(F.EXT_CATALOGUE))["scenarios"]

    def test_every_attack_variant_has_a_workload_file_and_a_runner_entry(self):
        for s in self.ext:
            if s["label"] != "malicious" or s["interpreter"] == "powershell":
                continue
            self.assertTrue(os.path.exists(os.path.join(WL, "%s.%s" % (s["behaviour"], EXT[s["interpreter"]]))), s["id"])
        self.assertIn('"sim_${b}_${i}${t}"', RUNNER)
        self.assertIn('"sim_${b}_powershell_t"', RUNNER)
        for b in ("bulk_file_modify", "beacon", "beacon_slow", "lolbin_chain", "shadow_copy_delete"):
            for fn in ("S-BulkFileModifyT", "S-BeaconT", "S-BeaconSlowT", "S-LolbinChainT", "S-ShadowCopyDeleteT"):
                self.assertIn(fn, open(os.path.join(WL, "ps_workloads.ps1")).read())

    def test_every_benign_scenario_is_built_by_the_runner(self):
        for s in self.ext:
            if s["label"] == "benign":
                base = re.sub(r"_t$", "", s["id"])
                self.assertIn('"%s' % base, RUNNER, s["id"])
                if s["split"] == "test":
                    self.assertIn(base + "${t}", RUNNER, s["id"])

    def test_test_variants_differ_from_dev_variants_in_every_script(self):
        for f in files():
            if f.endswith((".cmd", ".vbs", ".py")) and os.path.basename(f) not in ("dev_build.py", "web_curl.cmd", "inventory.vbs"):    # these three are dev-only benign workloads
                self.assertIn("test", open(f).read(), "%s has no test variant" % f)

    def test_scenarios_that_need_a_listener_are_declared_with_one(self):
        for beh, kind in (("beacon", "loopback"), ("beacon_slow", "lan")):
            self.assertIn('%s = "%s"' % (beh, kind), RUNNER)


class PythonWorkloads(unittest.TestCase):
    def run_py(self, name, work, **env):
        e = dict(os.environ, GL_WORK=work, GL_POOL=os.path.join(work, "pool.bin"), **env)
        return subprocess.run([sys.executable, os.path.join(WL, name)], env=e, capture_output=True, timeout=60)

    def lab(self, marker=True):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "pool.bin"), "wb").write(os.urandom(8000))
        if marker:
            open(os.path.join(d, ".glmarker"), "w").write("ghostlab")
        return d

    def test_bulk_file_modify_leaves_nothing_and_touches_only_its_names(self):
        for variant in ("dev", "test"):
            d = self.lab()
            open(os.path.join(d, "keep.txt"), "w").write("mine")
            r = self.run_py("bulk_file_modify.py", d, GL_VARIANT=variant)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(os.listdir(d)), [".glmarker", "keep.txt", "pool.bin"])

    def test_refuses_without_the_marker_and_changes_nothing(self):
        d = self.lab(marker=False)
        open(os.path.join(d, "doc1.docx"), "w").write("a real document")
        self.assertEqual(self.run_py("bulk_file_modify.py", d, GL_VARIANT="dev").returncode, 2)
        self.assertEqual(sorted(os.listdir(d)), ["doc1.docx", "pool.bin"])
        self.assertEqual(open(os.path.join(d, "doc1.docx")).read(), "a real document")

    def test_beacon_makes_the_declared_connections(self):
        d = self.lab()
        l = socket.socket()
        l.bind(("127.0.0.1", 0))
        l.listen(100)
        r = self.run_py("beacon.py", d, GL_VARIANT="dev", GL_ADDR="127.0.0.1", GL_PORT=str(l.getsockname()[1]))
        self.assertEqual(r.returncode, 0, r.stderr)
        l.settimeout(0.3)
        n = 0
        try:
            while True:
                l.accept()[0].close()
                n += 1
        except OSError:
            pass
        self.assertEqual(n, 6)

    def test_health_poll_is_regular_and_makes_six_plain_calls(self):
        # same checks as the slow beacon but benign: fixed interval, a GET, 6 calls. Time is skipped so the test is fast; the intervals are read from the sleeps.
        for variant, wait in (("dev", 5.0), ("test", 8.0)):
            d = self.lab()
            l = socket.socket()
            l.bind(("127.0.0.1", 0))
            l.listen(100)
            code = ("import time, runpy, sys, json\nsl=[]\ntime.sleep=lambda s: sl.append(s)\n"
                    "runpy.run_path(%r, run_name='__main__')\nprint(json.dumps(sl))" % os.path.join(WL, "health_poll.py"))
            e = dict(os.environ, GL_WORK=d, GL_VARIANT=variant, GL_ADDR="127.0.0.1", GL_PORT=str(l.getsockname()[1]))
            r = subprocess.run([sys.executable, "-c", code], env=e, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout.decode()), [wait] * 6)
            l.settimeout(0.3)
            got = []
            try:
                while True:
                    c = l.accept()[0]
                    c.settimeout(0.3)
                    got.append(c.recv(200))
                    c.close()
            except OSError:
                pass
            self.assertEqual(len(got), 6)
            self.assertTrue(all(g.startswith(b"GET /") for g in got))

    def test_health_poll_refuses_without_the_marker(self):
        d = self.lab(marker=False)
        self.assertEqual(self.run_py("health_poll.py", d, GL_VARIANT="dev", GL_ADDR="127.0.0.1", GL_PORT="9").returncode, 2)


if __name__ == "__main__":
    unittest.main()
