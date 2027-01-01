"""End-to-end run on a SYNTHETIC events file, frozen-file verification, reconciliation failure, reproducibility and isolation."""
import ast
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("GHOST_INTERNAL_SECRET", "x")

from model_pipeline.gie.m43 import fixtures as FX
from model_pipeline.gie.m43 import frozen as FZ
from model_pipeline.gie.m43 import rawtally as RT
from model_pipeline.gie.m43 import run_m43 as R
from model_pipeline.gie.m43 import states as S
from model_pipeline.gie.m43 import vocab as V

PKG = os.path.dirname(os.path.abspath(__file__))
ROOT = FZ.ROOT
HOST = "vm-test"


def write_events(path, stream):
    with open(path, "w") as fh:
        for e in stream:
            fh.write(json.dumps(e) + "\n")


def corpus():
    return FX.stream_basic() + [dict(e, ts=e["ts"] + 100.0, wall=e["wall"] + 100.0) for e in FX.stream_multiple(25)]


class Run(unittest.TestCase):
    def setUp(self):
        self.sha = mock.patch.object(R, "git_sha", return_value="a" * 40)
        self.sha.start()
        self.addCleanup(self.sha.stop)
        self.clean = mock.patch.object(R, "git_clean", return_value=True)
        self.clean.start()
        self.addCleanup(self.clean.stop)
        self.d = tempfile.mkdtemp()
        self.ev = os.path.join(self.d, "events.jsonl")
        write_events(self.ev, corpus())

    def test_run_is_clean_and_reconciles(self):
        r = R.run(HOST, self.ev)
        self.assertEqual(r["frozen"]["changed"], [])
        self.assertEqual(r["frozen"]["checked"], len(FZ.FROZEN))
        self.assertTrue(r["reconcile_ok"])
        self.assertEqual(r["input"]["bytes"], os.path.getsize(self.ev))
        self.assertEqual(len(r["input"]["sha256"]), 64)
        self.assertEqual(set(r["candidates"]), set(V.NAMES))
        self.assertTrue(all(c["state"] in S.CLASSES for c in r["candidates"].values()))
        self.assertTrue(all(c["reason"] for c in r["candidates"].values()))

    def test_two_runs_reproduce(self):
        a, b = R.run(HOST, self.ev), R.run(HOST, self.ev)
        self.assertEqual(R.compare(a, b), {"same_input": True, "same_digest": True, "same_states": True, "same_code_sha": True, "same_mapping_version": True,
                                           "both_worktrees_clean": True, "same_host": True, "reproducible": True})

    def test_two_different_input_files_with_identical_results_are_not_a_reproduction(self):
        twin = os.path.join(self.d, "twin.jsonl")
        write_events(twin, [dict(e, note="a field the mapping never reads") for e in corpus()])
        self.assertNotEqual(open(self.ev, "rb").read(), open(twin, "rb").read())
        a, b = R.run(HOST, self.ev), R.run(HOST, twin)
        self.assertEqual(a["digest"], b["digest"])                       # the premise: the computed results are identical
        self.assertEqual({n: c["state"] for n, c in a["candidates"].items()}, {n: c["state"] for n, c in b["candidates"].items()})
        self.assertNotEqual(a["input"]["sha256"], b["input"]["sha256"])
        c = R.compare(a, b)
        self.assertTrue(c["same_digest"] and c["same_states"] and c["same_code_sha"] and c["same_mapping_version"])
        self.assertFalse(c["same_input"])
        self.assertFalse(c["reproducible"])
        with mock.patch("sys.stdout"):
            R.main(["--host", HOST, "--events", self.ev, "--out", os.path.join(self.d, "p1")])
            R.main(["--host", HOST, "--events", twin, "--out", os.path.join(self.d, "p2")])
            self.assertEqual(R.main(["--compare", os.path.join(self.d, "p1.json"), os.path.join(self.d, "p2.json")]), 4)

    def test_a_different_code_sha_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        with mock.patch.object(R, "git_sha", return_value="b" * 40):
            b = R.run(HOST, self.ev)
        c = R.compare(a, b)
        self.assertTrue(c["same_input"] and c["same_digest"] and c["same_states"] and c["same_mapping_version"])
        self.assertFalse(c["same_code_sha"])
        self.assertFalse(c["reproducible"])

    def test_a_missing_code_sha_is_not_a_reproduction(self):
        with mock.patch.object(R, "git_sha", return_value=""):
            a, b = R.run(HOST, self.ev), R.run(HOST, self.ev)
        c = R.compare(a, b)
        self.assertFalse(c["same_code_sha"])
        self.assertFalse(c["reproducible"])

    def test_a_different_mapping_version_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        with mock.patch.object(V, "MAPPING_VERSION", "m43.mapping.v2"):
            b = R.run(HOST, self.ev)
        self.assertEqual(b["mapping_version"], "m43.mapping.v2")
        c = R.compare(a, b)
        self.assertTrue(c["same_input"] and c["same_digest"] and c["same_states"] and c["same_code_sha"])
        self.assertFalse(c["same_mapping_version"])
        self.assertFalse(c["reproducible"])

    def test_the_run_records_the_worktree_state(self):
        self.assertIs(R.run(HOST, self.ev)["clean_worktree"], True)
        with mock.patch.object(R, "git_clean", return_value=False):
            r = R.run(HOST, self.ev)
        self.assertIs(r["clean_worktree"], False)
        self.assertIn("clean working tree: False", R.render(r))

    def test_a_dirty_worktree_in_either_run_is_not_a_reproduction(self):
        clean = R.run(HOST, self.ev)
        with mock.patch.object(R, "git_clean", return_value=False):
            dirty = R.run(HOST, self.ev)
        for a, b in ((clean, dirty), (dirty, clean), (dirty, dirty)):
            c = R.compare(a, b)
            self.assertTrue(c["same_input"] and c["same_digest"] and c["same_states"] and c["same_code_sha"] and c["same_mapping_version"])
            self.assertFalse(c["both_worktrees_clean"])
            self.assertFalse(c["reproducible"])
        self.assertTrue(R.compare(clean, clean)["reproducible"])

    def test_an_unrecorded_or_non_boolean_worktree_state_is_not_clean(self):
        a = R.run(HOST, self.ev)
        for bad in (None, "clean", 1, "True"):
            b = dict(a, clean_worktree=bad)
            self.assertFalse(R.compare(a, b)["reproducible"], repr(bad))
        b = dict(a)
        del b["clean_worktree"]
        self.assertFalse(R.compare(a, b)["reproducible"])

    def test_an_empty_or_missing_mapping_version_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        for bad in ("", None):
            x, y = dict(a, mapping_version=bad), dict(a, mapping_version=bad)
            c = R.compare(x, y)
            self.assertFalse(c["same_mapping_version"], repr(bad))
            self.assertFalse(c["reproducible"], repr(bad))
        z = dict(a)
        del z["mapping_version"]
        self.assertFalse(R.compare(z, dict(z))["reproducible"])
        with mock.patch.object(V, "MAPPING_VERSION", ""):
            e1, e2 = R.run(HOST, self.ev), R.run(HOST, self.ev)
        self.assertFalse(R.compare(e1, e2)["reproducible"])

    def test_a_different_host_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        b = dict(a, host="other-host")
        c = R.compare(a, b)
        self.assertTrue(c["same_input"] and c["same_digest"] and c["same_states"] and c["same_code_sha"] and c["same_mapping_version"] and c["both_worktrees_clean"])
        self.assertFalse(c["same_host"])
        self.assertFalse(c["reproducible"])
        self.assertTrue(R.compare(a, dict(a))["same_host"])

    def test_a_missing_empty_or_non_string_host_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        for bad in ("", None, 0, ["vm-test"]):
            x, y = dict(a, host=bad), dict(a, host=bad)
            c = R.compare(x, y)
            self.assertFalse(c["same_host"], repr(bad))
            self.assertFalse(c["reproducible"], repr(bad))
        z = dict(a)
        del z["host"]
        self.assertFalse(R.compare(z, dict(z))["same_host"])
        self.assertFalse(R.compare(a, z)["reproducible"])
        self.assertFalse(R.compare(z, a)["reproducible"])

    def test_a_different_host_through_the_cli_exits_4(self):
        other = os.path.join(self.d, "h.jsonl")
        write_events(other, corpus() + [dict(e, host="other-host", machine_id="other-host") for e in FX.stream_basic()])
        with mock.patch("sys.stdout"):
            R.main(["--host", HOST, "--events", other, "--out", os.path.join(self.d, "h1")])
            R.main(["--host", "other-host", "--events", other, "--out", os.path.join(self.d, "h2")])
            self.assertEqual(R.main(["--compare", os.path.join(self.d, "h1.json"), os.path.join(self.d, "h2.json")]), 4)

    def test_a_different_digest_or_states_is_not_a_reproduction(self):
        a = R.run(HOST, self.ev)
        b = json.loads(json.dumps(a, default=str))
        b["digest"] = "0" * 16
        self.assertFalse(R.compare(a, b)["reproducible"])
        b = json.loads(json.dumps(a, default=str))
        b["candidates"]["m43_write_rate"]["state"] = "UNAVAILABLE"
        c = R.compare(a, b)
        self.assertFalse(c["same_states"])
        self.assertFalse(c["reproducible"])

    def test_a_different_input_changes_the_digest(self):
        other = os.path.join(self.d, "other.jsonl")
        write_events(other, FX.stream_basic())
        a, b = R.run(HOST, self.ev), R.run(HOST, other)
        self.assertNotEqual(a["digest"], b["digest"])
        self.assertFalse(R.compare(a, b)["same_input"])

    def test_other_hosts_are_ignored(self):
        other = os.path.join(self.d, "mixed.jsonl")
        write_events(other, FX.stream_basic() + [dict(e, host="other", machine_id="other") for e in FX.stream_basic()])
        a, b = R.run(HOST, other), R.run(HOST, self.ev)
        self.assertEqual(a["component_totals"]["write_path"], 5)
        self.assertGreater(b["component_totals"]["write_path"], 0)

    def test_main_writes_outputs_and_refuses_to_overwrite(self):
        out = os.path.join(self.d, "run1")
        with mock.patch("sys.stdout"):
            self.assertEqual(R.main(["--host", HOST, "--events", self.ev, "--out", out]), 0)
            self.assertTrue(os.path.exists(out + ".json") and os.path.exists(out + ".txt"))
            self.assertEqual(R.main(["--host", HOST, "--events", self.ev, "--out", out]), 2)
            out2 = os.path.join(self.d, "run2")
            self.assertEqual(R.main(["--host", HOST, "--events", self.ev, "--out", out2]), 0)
            self.assertEqual(R.main(["--compare", out + ".json", out2 + ".json"]), 0)

    def test_compare_exit_code_when_not_reproducible(self):
        a, b = os.path.join(self.d, "a"), os.path.join(self.d, "b")
        other = os.path.join(self.d, "o.jsonl")
        write_events(other, FX.stream_basic())
        with mock.patch("sys.stdout"):
            R.main(["--host", HOST, "--events", self.ev, "--out", a])
            R.main(["--host", HOST, "--events", other, "--out", b])
            self.assertEqual(R.main(["--compare", a + ".json", b + ".json"]), 4)

    def test_input_file_is_not_modified(self):
        before = open(self.ev, "rb").read()
        R.run(HOST, self.ev)
        self.assertEqual(before, open(self.ev, "rb").read())

    def test_a_changed_frozen_file_is_reported_and_fails_the_run(self):
        bad = dict(FZ.FROZEN, **{"detection/behavioral/features.py": "0" * 64})
        with mock.patch.object(FZ, "FROZEN", bad):
            r = R.run(HOST, self.ev)
            self.assertEqual(r["frozen"]["changed"], ["detection/behavioral/features.py"])
            self.assertEqual(FZ.check(), ["detection/behavioral/features.py"])
            with mock.patch("sys.stdout"):
                self.assertEqual(R.main(["--host", HOST, "--events", self.ev, "--out", os.path.join(self.d, "f")]), 3)

    def test_a_reconciliation_failure_fails_the_run(self):
        real = RT.RawTally.observe

        def miscount(self, e):
            real(self, e)
            if e.get("type") == "unlink":
                self.c["unlink"] += 1
        with mock.patch.object(RT.RawTally, "observe", miscount):
            r = R.run(HOST, self.ev)
            self.assertFalse(r["reconcile_ok"])
            self.assertFalse(r["reconcile"]["unlink"]["equal"])
            with mock.patch("sys.stdout"):
                self.assertEqual(R.main(["--host", HOST, "--events", self.ev, "--out", os.path.join(self.d, "g")]), 5)

    def test_the_report_makes_no_detection_claim(self):
        txt = R.render(R.run(HOST, self.ev)).lower()
        for banned in ("improves detection", "improved detection", "detection improvement", "better detection", "more accurate", "higher recall", "auroc", "precision",
                       "production-ready", "validated"):
            self.assertNotIn(banned, txt, banned)
        self.assertIn("not detection results", txt)

    def test_the_live_tree_is_unchanged_on_disk(self):
        self.assertEqual(FZ.check(), [])
        self.assertEqual(len(FZ.FROZEN), 22)
        for rel in FZ.FROZEN:
            self.assertTrue(os.path.exists(os.path.join(ROOT, rel)), rel)


class GitClean(unittest.TestCase):
    """The real check against throw-away git repositories (no network, nothing outside a temp directory)."""

    def git(self, d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"] + list(args), check=True, capture_output=True, timeout=60)

    def repo(self):
        d = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", d], check=True, capture_output=True, timeout=60)
        with open(os.path.join(d, "a.txt"), "w") as fh:
            fh.write("one\n")
        self.git(d, "add", "a.txt")
        self.git(d, "commit", "-q", "-m", "first")
        return d

    def test_clean_tree(self):
        self.assertIs(R.git_clean(self.repo()), True)

    def test_modified_tracked_file(self):
        d = self.repo()
        with open(os.path.join(d, "a.txt"), "a") as fh:
            fh.write("two\n")
        self.assertIs(R.git_clean(d), False)

    def test_staged_change(self):
        d = self.repo()
        with open(os.path.join(d, "a.txt"), "a") as fh:
            fh.write("two\n")
        self.git(d, "add", "a.txt")
        self.assertIs(R.git_clean(d), False)

    def test_untracked_file(self):
        d = self.repo()
        with open(os.path.join(d, "new.py"), "w") as fh:
            fh.write("x = 1\n")
        self.assertIs(R.git_clean(d), False)

    def test_not_a_git_checkout_or_missing_directory_is_not_clean(self):
        self.assertIs(R.git_clean(tempfile.mkdtemp()), False)
        self.assertIs(R.git_clean(os.path.join(tempfile.mkdtemp(), "nope")), False)

    def test_the_check_does_not_change_the_tree(self):
        d = self.repo()
        before = subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True, text=True).stdout
        R.git_clean(d)
        R.git_clean(d)
        self.assertEqual(before, subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True, text=True).stdout)

    def test_a_failing_or_missing_git_is_not_clean(self):
        d = self.repo()
        for exc in (FileNotFoundError("git"), subprocess.TimeoutExpired("git", 1), subprocess.SubprocessError("x")):
            with mock.patch.object(R.subprocess, "run", side_effect=exc):
                self.assertIs(R.git_clean(d), False, repr(exc))

    def test_this_checkout_can_be_judged(self):
        self.assertIn(R.git_clean(), (True, False))


class Isolation(unittest.TestCase):
    def pkg_files(self):
        return [os.path.join(PKG, n) for n in sorted(os.listdir(PKG)) if n.endswith(".py")]

    def test_package_names_no_other_candidate_package(self):
        for tag in ("b", "c", "d", "e"):
            needle = "m41" + tag
            for p in self.pkg_files():
                self.assertNotIn(needle, open(p).read(), os.path.basename(p))

    def test_package_imports_only_the_standard_library_numpy_and_one_research_module(self):
        allowed_abs_top = {"__future__", "argparse", "ast", "collections", "hashlib", "importlib", "json", "os", "subprocess", "sys", "tempfile", "unittest", "numpy", "model_pipeline", "random"}
        for p in self.pkg_files():
            is_test = os.path.basename(p).startswith("test_") or os.path.basename(p) == "mutation_check.py"
            for n in ast.walk(ast.parse(open(p).read())):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.assertIn(a.name.split(".")[0], allowed_abs_top, (p, a.name))
                elif isinstance(n, ast.ImportFrom):
                    if n.level == 0:
                        top = (n.module or "").split(".")[0]
                        self.assertIn(top, allowed_abs_top, (p, n.module))
                        if top == "model_pipeline":
                            self.assertTrue(is_test, "only tests may use absolute repo imports: %s" % p)
                            self.assertTrue((n.module or "").startswith("model_pipeline.gie.m43"), (p, n.module))
                    elif n.level == 2:
                        self.assertEqual([a.name for a in n.names], ["family_eval"], p)
                        self.assertIsNone(n.module)
                    else:
                        self.assertEqual(n.level, 1, p)

    def tracked_text_files(self):
        out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, timeout=60)
        if out.returncode == 0 and out.stdout.strip():
            return [os.path.join(ROOT, x) for x in out.stdout.splitlines()]
        files = []
        for d, dirs, names in os.walk(ROOT):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "target", "__pycache__")]
            files += [os.path.join(d, n) for n in names]
        return files

    def test_no_other_file_mentions_this_package(self):
        needle = "m4" + "3"
        exts = (".py", ".md", ".yml", ".yaml", ".sh", ".toml", ".txt", ".ini", ".cfg", ".rs", ".c", ".h")
        for p in self.tracked_text_files():
            if p.startswith(PKG + os.sep) or not p.endswith(exts) or not os.path.isfile(p) or os.path.getsize(p) > 3_000_000:
                continue
            with open(p, errors="ignore") as fh:
                self.assertNotIn(needle, fh.read().lower(), os.path.relpath(p, ROOT))

    def test_no_live_module_reads_caches_or_the_network(self):
        for p in self.pkg_files():
            text = open(p).read()
            for banned in ("ghostlab_cache", "socket", "requests", "urllib", "clickhouse", "kafka"):
                if os.path.basename(p) in ("test_run.py", "mutation_check.py"):
                    continue
                self.assertNotIn(banned, text.lower(), (os.path.basename(p), banned))

    def test_the_package_never_opens_a_file_for_writing_except_its_run_outputs(self):
        for p in self.pkg_files():
            base = os.path.basename(p)
            if base.startswith("test_") or base == "mutation_check.py":
                continue
            for n in ast.walk(ast.parse(open(p).read())):
                if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "open" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and "w" in str(n.args[1].value):
                    self.assertEqual(base, "run_m43.py")


if __name__ == "__main__":
    unittest.main()
