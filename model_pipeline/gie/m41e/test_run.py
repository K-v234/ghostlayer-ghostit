import ast
import hashlib
import json
import os
import tempfile
import unittest

from model_pipeline.gie.m41e import classify as K
from model_pipeline.gie.m41e import fixtures as X
from model_pipeline.gie.m41e import frozen as FZ
from model_pipeline.gie.m41e import run_m41e as R

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = FZ.ROOT


def write_events(path, linux_host="lin-1", win_host="win-1"):
    rows = []
    for e in X.linux_stream():
        rows.append(dict(e, host=linux_host, machine_id=linux_host, event_uuid="L%d" % len(rows)))
    for e in X.windows_stream():
        rows.append(dict(e, host=win_host, machine_id=win_host, event_uuid="W%d" % len(rows)))
    rows.append({"ts": X.T0 + 1.0, "type": "detection", "comm": "detection:rules", "host": linux_host, "machine_id": linux_host, "event_uuid": "own1"})   # the platform's own output
    rows.append({"ts": X.T0 + 1.0, "type": "exec", "comm": "other", "host": "elsewhere", "machine_id": "elsewhere", "event_uuid": "else1", "file": "/bin/ls"})
    rows.sort(key=lambda r: r["ts"])
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


class Runner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.ev = os.path.join(cls.d, "events.jsonl")
        write_events(cls.ev)

    def test_linux_and_windows_runs_are_separate(self):
        lin = R.run("linux", "lin-1", self.ev)
        win = R.run("windows", "win-1", self.ev)
        self.assertEqual(lin["platform"], "linux")
        self.assertEqual(win["platform"], "windows")
        self.assertEqual(lin["counts"]["own_engine_events_skipped"], 1)
        self.assertEqual(lin["counts"]["events_fed"], len(X.linux_stream()))       # the other host's events are not read
        self.assertEqual(win["counts"]["events_fed"], len(X.windows_stream()))
        self.assertEqual(lin["states"]["mmap_exec_rate"], K.NONZERO)
        self.assertEqual(win["states"]["mmap_exec_rate"], K.UNAVAILABLE)
        self.assertEqual(win["states"]["shadow_delete_ct"], K.UNAVAILABLE)
        self.assertEqual(lin["frozen"]["changed"], [])
        self.assertEqual(win["frozen"]["checked"], len(FZ.FROZEN))

    def test_two_runs_reproduce(self):
        a, b = R.run("linux", "lin-1", self.ev), R.run("linux", "lin-1", self.ev)
        c = R.compare(a, b)
        self.assertTrue(c["reproducible"] and c["same_input"])
        w = R.run("windows", "win-1", self.ev)
        self.assertFalse(R.compare(a, w)["reproducible"])

    def test_input_is_not_modified(self):
        h = lambda: hashlib.sha256(open(self.ev, "rb").read()).hexdigest()
        before = h()
        R.run("windows", "win-1", self.ev)
        self.assertEqual(h(), before)

    def test_main_writes_new_files_and_refuses_to_overwrite(self):
        out = os.path.join(self.d, "o1")
        self.assertEqual(R.main(["--platform", "linux", "--host", "lin-1", "--events", self.ev, "--out", out]), 0)
        r = json.load(open(out + ".json"))
        self.assertEqual(r["schema"], R.SCHEMA)
        self.assertIn("NOTE: states describe INPUT", open(out + ".txt").read())
        before = open(out + ".json").read()
        self.assertEqual(R.main(["--platform", "linux", "--host", "lin-1", "--events", self.ev, "--out", out]), 2)
        self.assertEqual(open(out + ".json").read(), before)

    def test_compare_exit_codes(self):
        o1, o2, o3 = (os.path.join(self.d, n) for n in ("c1", "c2", "c3"))
        R.main(["--platform", "linux", "--host", "lin-1", "--events", self.ev, "--out", o1])
        R.main(["--platform", "linux", "--host", "lin-1", "--events", self.ev, "--out", o2])
        R.main(["--platform", "windows", "--host", "win-1", "--events", self.ev, "--out", o3])
        self.assertEqual(R.main(["--compare", o1 + ".json", o2 + ".json"]), 0)
        self.assertEqual(R.main(["--compare", o1 + ".json", o3 + ".json"]), 4)

    def test_frozen_change_is_exit_3(self):
        real = FZ.hashes
        calls = {"n": 0}

        def fake():
            calls["n"] += 1
            h = dict(real())
            if calls["n"] > 1:
                h["detection/behavioral/features.py"] = "0" * 64
            return h
        FZ.hashes = fake
        try:
            r = R.run("linux", "lin-1", self.ev)
        finally:
            FZ.hashes = real
        self.assertEqual(r["frozen"]["changed"], ["detection/behavioral/features.py"])

    def test_render_lists_every_feature(self):
        t = R.render(R.run("windows", "win-1", self.ev))
        for n in ("proc_spawn_rate", "session_duration_z", "shadow_delete_ct"):
            self.assertIn(n, t)
        for c in K.CLASSES:
            self.assertIn(c, t)


class FrozenFiles(unittest.TestCase):
    def test_frozen_files_match_the_recorded_hashes(self):
        self.assertEqual(FZ.check(), [])

    def test_check_reports_a_changed_file(self):
        real = dict(FZ.FROZEN)
        FZ.FROZEN["detection/behavioral/features.py"] = "0" * 64
        try:
            self.assertEqual(FZ.check(), ["detection/behavioral/features.py"])
        finally:
            FZ.FROZEN.clear()
            FZ.FROZEN.update(real)
        self.assertEqual(FZ.check(), [])

    def test_table_covers_the_files_the_task_names(self):
        for p in ("detection/behavioral/features.py", "detection/behavioral/engine.py", "detection/behavioral/baseline.py", "detection/behavioral/anchors.py", "detection/rules.py",
                  "detectors/mitre_gap_detectors.py", "detectors/lolbin_detector.py", "model_pipeline/gie/live_replay.py", "model_pipeline/gie/live_replay_a.py",
                  "model_pipeline/gie/live_replay_b.py", "model_pipeline/gie/live_replay_c.py", "model_pipeline/gie/family_eval.py", "model_pipeline/gie/capture.py"):
            self.assertIn(p, FZ.FROZEN)
        self.assertEqual(len(FZ.FROZEN), 17)
        for h in FZ.FROZEN.values():
            self.assertEqual(len(h), 64)


class Isolation(unittest.TestCase):
    SKIP = (".git", "node_modules", "target", "__pycache__", ".venv", "venv", "site-packages")

    def py_files(self, top):
        for d, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if x not in self.SKIP]
            for f in files:
                if f.endswith(".py"):
                    yield os.path.join(d, f)

    def test_nothing_outside_this_package_mentions_it(self):
        needle = "m41" + "e"
        hits = []
        for p in self.py_files(ROOT):
            if os.path.realpath(p).startswith(os.path.realpath(HERE) + os.sep):
                continue
            if needle in open(p, errors="ignore").read():
                hits.append(os.path.relpath(p, ROOT))
        self.assertEqual(hits, [])

    def test_sources_import_only_the_standard_library_this_package_and_the_frozen_reader(self):
        allowed_abs = {"argparse", "hashlib", "importlib", "importlib.util", "json", "os", "subprocess", "sys", "collections", "__future__"}
        for p in self.py_files(HERE):
            name = os.path.basename(p)
            if name.startswith("test_") or name == "mutation_check.py":
                continue
            tree = ast.parse(open(p).read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.assertIn(a.name, allowed_abs, "%s imports %s" % (name, a.name))
                elif isinstance(n, ast.ImportFrom):
                    if n.level == 0:
                        self.assertIn(n.module, allowed_abs, "%s imports %s" % (name, n.module))
                    else:
                        self.assertIn(n.level, (1, 2), name)
                        if n.level == 2:
                            self.assertEqual((n.module, [a.name for a in n.names]), (None, ["family_eval"]), name)   # the one read-only reader of the frozen events format

    def test_no_reference_to_the_other_candidate_packages(self):
        for p in self.py_files(HERE):
            text = open(p).read()
            for tag in ("b", "c", "d"):
                self.assertNotIn("m41" + tag, text, os.path.basename(p))

    def test_the_live_directories_do_not_import_it(self):
        needle = "m41" + "e"
        for top in ("detection", "detectors", "lanes", "control", "db", "gateway", "fl", "agent", "dashboard"):
            base = os.path.join(ROOT, top)
            if not os.path.isdir(base):
                continue
            for p in self.py_files(base):
                self.assertNotIn(needle, open(p, errors="ignore").read(), p)

    def test_no_source_writes_a_file_except_the_runner_output(self):
        for p in self.py_files(HERE):
            name = os.path.basename(p)
            if name.startswith("test_") or name == "mutation_check.py":
                continue
            for n in ast.walk(ast.parse(open(p).read())):
                if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "open":
                    mode = ""
                    if len(n.args) > 1 and isinstance(n.args[1], ast.Constant):
                        mode = str(n.args[1].value)
                    for kw in n.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                            mode = str(kw.value.value)
                    if any(c in mode for c in "wax+"):
                        self.assertEqual(name, "run_m41e.py")


if __name__ == "__main__":
    unittest.main()
