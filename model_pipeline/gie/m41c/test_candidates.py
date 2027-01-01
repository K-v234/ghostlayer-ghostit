"""M4.1c candidate tests: pure logic on synthetic data. Every REMOVE carries a reason; UNSCORABLE is never RETAIN or REMOVE; nothing outside m41c imports this package."""
import os
import unittest

from model_pipeline.gie.m41c import candidates as CD
from model_pipeline.gie.m41c.candidates import Context, Firing, Verdict

SCOPE = ("", "h1", "")
PATHS = ("/etc/cron.d/", "/etc/cron.daily/", "~/.bashrc", "~/.profile", "/etc/systemd/system/", "/etc/rc.local")


def fir(ts=100.0, file_="/tmp/a.sh", parent="bash", breadth=1, pid=10, phase="eval", cls="benign", comm="bash", ppid=9, tree=False, typ="open"):
    return Firing(phase=phase, where="x", cls=cls, ts=ts, comm=comm, pid=pid, ppid=ppid, type=typ, file=file_, tree=tree, scope=SCOPE, parent=parent, breadth=breadth)


class Preregistered(unittest.TestCase):
    def test_parameters_are_fixed_constants(self):
        self.assertEqual((CD.EXEC_WINDOW_S, CD.BREADTH_WINDOW_S, CD.BREADTH_K), (30.0, 10.0, (10, 20, 50)))
        self.assertEqual(CD.PREREGISTERED["BREADTH_K"], [10, 20, 50])
        self.assertEqual(set(CD.R14_CANDIDATES), {"ORIGINAL", "R14-A", "R14-B(K=10)", "R14-B(K=20)", "R14-B(K=50)", "R14-C"})
        self.assertEqual(set(CD.T_CANDIDATES), {"ORIGINAL", "T-A", "T-B", "T-C", "T-D"})

    def test_no_product_path_exclusion_in_code(self):
        src = open(CD.__file__).read()
        for bad in ("ghostit-sync", "ghostit-backup", "isolation-allow", "ghostit-agent", "/tmp/ghostlab"):
            self.assertNotIn(bad, src)


class R14A(unittest.TestCase):
    def setUp(self):
        self.ctx = Context()
        self.ctx.see("eval", 1000.0)

    def test_exec_of_same_file_within_window_retains(self):
        self.ctx.add_exec(SCOPE, "/tmp/a.sh", 105.0)
        v, code, _ = CD.r14_a_sequence(fir(ts=100.0), self.ctx)
        self.assertEqual((v, code), (Verdict.RETAIN, "exec_follows"))

    def test_no_exec_removes_with_reason(self):
        v, code, detail = CD.r14_a_sequence(fir(ts=100.0), self.ctx)
        self.assertEqual((v, code), (Verdict.REMOVE, "no_exec_in_window"))
        self.assertIn("/tmp/a.sh", detail)

    def test_exec_before_open_or_after_window_does_not_count(self):
        self.ctx.add_exec(SCOPE, "/tmp/a.sh", 99.0)
        self.ctx.add_exec(SCOPE, "/tmp/a.sh", 130.1)
        self.assertEqual(CD.r14_a_sequence(fir(ts=100.0), self.ctx)[0], Verdict.REMOVE)

    def test_exec_exactly_at_window_end_counts(self):
        self.ctx.add_exec(SCOPE, "/tmp/a.sh", 130.0)
        self.assertEqual(CD.r14_a_sequence(fir(ts=100.0), self.ctx)[0], Verdict.RETAIN)

    def test_different_file_or_machine_does_not_count(self):
        self.ctx.add_exec(SCOPE, "/tmp/b.sh", 105.0)
        self.ctx.add_exec(("", "other", ""), "/tmp/a.sh", 105.0)
        self.assertEqual(CD.r14_a_sequence(fir(ts=100.0), self.ctx)[0], Verdict.REMOVE)

    def test_window_past_end_of_phase_is_unscorable_not_removed(self):
        self.ctx.last_ts["eval"] = 110.0
        self.assertEqual(CD.r14_a_sequence(fir(ts=100.0), self.ctx)[:2], (Verdict.UNSCORABLE, "window_not_observed"))

    def test_full_exec_index_is_unscorable(self):
        self.ctx.exec_index_full = True
        self.assertEqual(CD.r14_a_sequence(fir(ts=100.0), self.ctx)[0], Verdict.UNSCORABLE)


class R14B(unittest.TestCase):
    def test_threshold_boundaries(self):
        fn = CD.make_r14_b(10)
        self.assertEqual(fn(fir(breadth=10), Context())[0], Verdict.RETAIN)
        v, code, detail = fn(fir(breadth=9), Context())
        self.assertEqual((v, code), (Verdict.REMOVE, "breadth_below_k"))
        self.assertIn("K=10", detail)

    def test_no_pid_is_unscorable(self):
        self.assertEqual(CD.make_r14_b(10)(fir(pid=0), Context())[0], Verdict.UNSCORABLE)

    def test_breadth_counts_distinct_paths_in_window(self):
        c = Context()
        for i in range(5):
            n = c.breadth(SCOPE, 7, "/tmp/f%d" % i, 100.0 + i)
        self.assertEqual(n, 5)
        self.assertEqual(c.breadth(SCOPE, 7, "/tmp/f0", 105.0), 5)               # repeat of a path adds nothing
        self.assertEqual(c.breadth(SCOPE, 7, "/tmp/f9", 120.0), 1)               # all earlier opens left the 10 s window
        self.assertEqual(c.breadth(SCOPE, 8, "/tmp/f0", 120.0), 1)               # another process has its own count

    def test_breadth_window_edge(self):
        c = Context()
        c.breadth(SCOPE, 1, "/tmp/a", 100.0)
        self.assertEqual(c.breadth(SCOPE, 1, "/tmp/b", 110.0), 2)                # exactly 10 s apart: still inside
        self.assertEqual(c.breadth(SCOPE, 1, "/tmp/c", 110.1), 2)                # /tmp/a has left

    def test_three_k_values_are_independent_candidates(self):
        f = fir(breadth=20)
        got = {n: CD.R14_CANDIDATES[n](f, Context())[0] for n in ("R14-B(K=10)", "R14-B(K=20)", "R14-B(K=50)")}
        self.assertEqual(got, {"R14-B(K=10)": Verdict.RETAIN, "R14-B(K=20)": Verdict.RETAIN, "R14-B(K=50)": Verdict.REMOVE})


class R14C(unittest.TestCase):
    def test_shell_parent_retained_other_removed_unknown_unscorable(self):
        c = Context()
        self.assertEqual(CD.r14_c_parent(fir(parent="bash"), c)[0], Verdict.RETAIN)
        self.assertEqual(CD.r14_c_parent(fir(parent="sh"), c)[0], Verdict.RETAIN)
        v, code, detail = CD.r14_c_parent(fir(parent="cron"), c)
        self.assertEqual((v, code), (Verdict.REMOVE, "parent_not_shell"))
        self.assertIn("cron", detail)
        self.assertEqual(CD.r14_c_parent(fir(parent=None), c)[:2], (Verdict.UNSCORABLE, "parent_unknown"))


class Stored(unittest.TestCase):
    def test_once_per_second_per_comm_and_tree(self):
        fs = [fir(ts=10.1), fir(ts=10.5), fir(ts=10.7, comm="sh"), fir(ts=11.2), fir(ts=11.3, tree=True)]
        v = [Verdict.RETAIN] * 5
        self.assertEqual(CD.dedup_stored(fs, v, (Verdict.RETAIN,)), {("eval", "benign"): 4})

    def test_removed_firing_does_not_occupy_the_second(self):
        fs = [fir(ts=10.1), fir(ts=10.5)]
        self.assertEqual(CD.dedup_stored(fs, [Verdict.REMOVE, Verdict.RETAIN], (Verdict.RETAIN,)), {("eval", "benign"): 1})

    def test_unscorable_only_counted_when_asked(self):
        fs = [fir(ts=10.1)]
        self.assertEqual(CD.dedup_stored(fs, [Verdict.RETAIN] * len(fs), (Verdict.RETAIN,), lambda f: "all"), {"all": CD.dedup_stored(fs, [Verdict.RETAIN] * len(fs), (Verdict.RETAIN,))[("eval", "benign")]})
        self.assertEqual(CD.dedup_stored(fs, [Verdict.UNSCORABLE], (Verdict.RETAIN,)), {})
        self.assertEqual(CD.dedup_stored(fs, [Verdict.UNSCORABLE], (Verdict.RETAIN, Verdict.UNSCORABLE)), {("eval", "benign"): 1})

    def test_identity_retains_everything(self):
        self.assertEqual(CD.r14_identity(fir(), Context())[0], Verdict.RETAIN)


def ev(typ, file_="/etc/systemd/system/x.service", **k):
    d = {"type": typ, "file": file_, "comm": "cat"}
    d.update(k)
    return d


class T1547(unittest.TestCase):
    def test_a_removes_only_detection_records(self):
        self.assertEqual(CD.t_a_hygiene(ev("detection"), PATHS, False)[:2], (Verdict.REMOVE, "echo_record"))
        self.assertEqual(CD.t_a_hygiene(ev("open"), PATHS, False)[0], Verdict.RETAIN)

    def test_b_type_gate(self):
        for t in ("open", "lsm_open", "write", "rename", "file_write"):
            self.assertEqual(CD.t_b_type_gate(ev(t), PATHS, False)[0], Verdict.RETAIN, t)
        for t in ("read", "detection", "exec", "unlink"):
            v, code, _ = CD.t_b_type_gate(ev(t), PATHS, False)
            self.assertEqual((v, code), (Verdict.REMOVE, "type_not_allowed"), t)

    def test_c_component_match(self):
        self.assertTrue(CD.component_match("/etc/systemd/system/a.service", PATHS))
        self.assertTrue(CD.component_match("/etc/cron.d/job", PATHS))
        self.assertTrue(CD.component_match("/home/u/.bashrc", PATHS))
        self.assertTrue(CD.component_match("/etc/rc.local", PATHS))
        self.assertFalse(CD.component_match("/etc/rc.local.bak", PATHS))
        self.assertFalse(CD.component_match("/var/backup/etc/systemd/system/a", PATHS))        # substring-anywhere
        self.assertFalse(CD.component_match("/home/u/.bashrc.orig", PATHS))
        self.assertFalse(CD.component_match("Real write to known persistence location: '/etc/systemd/system/x'", PATHS))
        v, code, detail = CD.t_c_components(ev("open", "/var/backup/etc/systemd/system/a"), PATHS, False)
        self.assertEqual((v, code), (Verdict.REMOVE, "substring_only"))
        self.assertIn("/var/backup", detail)

    def test_d_flags_not_observed_is_unscorable_for_opens(self):
        for t in ("open", "lsm_open"):
            self.assertEqual(CD.t_d_write_intent(ev(t), PATHS, False)[:2], (Verdict.UNSCORABLE, "flags_not_observed"))

    def test_d_flags_observed(self):
        self.assertEqual(CD.t_d_write_intent(ev("open", flags=0), PATHS, True)[0], Verdict.REMOVE)
        self.assertEqual(CD.t_d_write_intent(ev("open", flags=0o1), PATHS, True)[0], Verdict.RETAIN)
        self.assertEqual(CD.t_d_write_intent(ev("open", flags=0o100), PATHS, True)[0], Verdict.RETAIN)
        self.assertEqual(CD.t_d_write_intent(ev("open", flags=0o2000000), PATHS, True)[0], Verdict.REMOVE)       # non-zero, no write bit
        self.assertEqual(CD.t_d_write_intent(ev("open"), PATHS, True)[0], Verdict.UNSCORABLE)                    # key absent
        self.assertEqual(CD.t_d_write_intent(ev("open", flags="x"), PATHS, True)[0], Verdict.UNSCORABLE)
        self.assertEqual(CD.t_d_write_intent(ev("lsm_open", flags=0), PATHS, True)[0], Verdict.UNSCORABLE)       # agent never fills lsm flags

    def test_d_types(self):
        self.assertEqual(CD.t_d_write_intent(ev("write"), PATHS, False)[0], Verdict.RETAIN)
        self.assertEqual(CD.t_d_write_intent(ev("read"), PATHS, False)[0], Verdict.REMOVE)
        self.assertEqual(CD.t_d_write_intent(ev("detection"), PATHS, False)[:2], (Verdict.UNSCORABLE, "not_a_file_operation"))

    def test_unscorable_is_never_a_removal(self):
        for name, fn in CD.T_CANDIDATES.items():
            for t in ("open", "lsm_open", "write", "read", "detection", "exec"):
                v, code, detail = fn(ev(t), PATHS, False)
                self.assertIn(v, tuple(Verdict))
                self.assertTrue(code and detail, (name, t))                    # every verdict, REMOVE included, has a reason code and a detail


class Isolation(unittest.TestCase):
    def test_nothing_outside_m41c_mentions_the_package(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        own = os.path.join(root, "model_pipeline", "gie", "m41c") + os.sep
        hits = []
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "__pycache__", "target", "vendor")]
            for f in files:
                if not f.endswith((".py", ".sh", ".yml", ".yaml", ".toml", ".cfg", ".ini")):
                    continue
                p = os.path.join(d, f)
                if p.startswith(own):
                    continue
                try:
                    txt = open(p, errors="ignore").read()
                except OSError:
                    continue
                if "gie.m41c" in txt or "gie/m41c" in txt or "import m41c" in txt:
                    hits.append(os.path.relpath(p, root))
        self.assertEqual(hits, [])

    def test_module_imports_only_stdlib(self):
        import re
        src = open(CD.__file__).read()
        mods = set(re.findall(r"^(?:from|import) ([\w\.]+)", src, re.M))
        self.assertEqual(mods - {"__future__", "bisect", "enum", "collections", "dataclasses", "typing"}, set())


if __name__ == "__main__":
    unittest.main()
