"""M4.1a tests: synthetic captures only. The observer must change nothing (M4.0 and M4.0a digests identical), gate tables must agree with the real rules,
the T1547 replica must agree with the live function, and the tables must say which shell/path/parent/type/args produced what."""
import importlib
import json
import os
import tempfile
import unittest

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie import live_replay_b as B
from model_pipeline.gie.test_gie_live_replay import Args, _base, _eval, _ev, _write, T0


def _add(tmp, rows):
    path = os.path.join(tmp, "ee.jsonl")
    cur = [json.loads(x) for x in open(path)]
    cur += rows
    cur.sort(key=lambda r: r["ts"])
    _write(path, cur)


class LiveReplayB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lrb_test_")
        _base(self.tmp)

    def test_observer_changes_nothing(self):
        """M4.0 digest and the M4.0a digest are the same with and without the M4.1a observer; the module patch is undone."""
        _eval(self.tmp)
        _add(self.tmp, [_ev(910, 4010, comm="bash", type="read", file="/tmp/dup.sh", pid=9010, ppid=9000, args=""),
                        _ev(911, 4015, comm="bash", type="read", file="/tmp/dup.sh", pid=9010, ppid=9000, args="")])   # R014 dedups repeated reads (module state the observer must not touch)
        plain_m40 = R.run(Args(self.tmp))["digest"]
        plain_a = A.run(Args(self.tmp))
        orig = A.ReplayA
        res = B.run(Args(self.tmp))
        self.assertIs(A.ReplayA, orig)
        self.assertEqual(res["m40_digest"], plain_m40)
        self.assertEqual(res["m40_digest"], plain_a["m40_digest"])
        self.assertEqual(res["digest_a"], plain_a["digest_a"])
        self.assertEqual(res["engine"], plain_a["engine"])                                       # raw hit counts and every engine counter identical

    def test_expected_digest_check_fails_on_mismatch(self):
        _eval(self.tmp)
        a = Args(self.tmp)
        a.expect_m40, a.expect_a = "0" * 16, ""
        res = B.run(a)
        self.assertEqual(res["checks"]["m40_digest"]["status"], "FAIL")
        self.assertEqual(res["checks"]["digest_a"]["status"], "NOT CHECKED")

    def test_gates_agree_with_the_real_rules(self):
        """For each rule an event that really fires it passes its gate; the Windows counterpart event is not seen by the real rule but is counted as a counterpart."""
        rules = R.load_live(self.tmp)["rules"]
        cases = {
            "R001": dict(type="canary_hit", comm="x", file="decoy"),
            "R002": dict(type="open", comm="bash", file="/etc/shadow"),
            "R003": dict(type="connect", comm="x", daddr="8.8.8.8", dport=4444),
            "R004": dict(type="connect", comm="python3", daddr="8.8.8.8", dport=443),
            "R005": dict(type="connect", comm="bash", daddr="8.8.8.8", dport=443),
            "R012": dict(type="connect", comm="nc", daddr="8.8.8.8", dport=80),
            "R006": dict(type="exec", comm="x", file="/usr/bin/nmap"),
            "R007": dict(type="unlink", comm="x", file="/var/log/x.log"),
            "R008": dict(type="exec", comm="curl", args="-o /tmp/x"),
            "R014": dict(type="open", comm="bash", file="/tmp/x.sh"),
            "R015": dict(type="open", comm="cat", file="/home/u/.npmrc"),
            "R016": dict(type="exec", comm="x", args="gdb ptrace"),
            "R017": dict(type="write", comm="x", file="/etc/cron.d/x"),
            "R018": dict(type="exec", comm="x", args="vssadmin delete shadows /all"),
        }
        gates = {g[0]: g for g in B.GATES}
        self.assertEqual(set(cases), set(gates))
        for rule, ev in cases.items():
            ev = dict({"args": "", "file": "", "daddr": "", "dport": 0}, **ev)
            d = rules.check_event(dict(ev))
            self.assertIsNotNone(d, rule)
            self.assertEqual(d.rule_id, rule)
            self.assertEqual(B.gate_pass(gates[rule], ev), (True, True, True), rule)
        win = {"R004": dict(type="net_connect", comm="Python.EXE", daddr="8.8.8.8", dport=443, args="", file=""),
               "R008": dict(type="process_exec", comm="CURL.EXE", args="-o /tmp/x", file="", daddr="", dport=0),
               "R007": dict(type="file_delete", comm="x.exe", file="/var/log/x.log", args="", daddr="", dport=0),
               "R017": dict(type="file_write", comm="x.exe", file="/etc/cron.d/x", args="", daddr="", dport=0)}
        for rule, ev in win.items():
            self.assertIsNone(rules.check_event(dict(ev)), rule)                       # the real rule cannot see the Windows name
            self.assertFalse(B.gate_pass(gates[rule], ev)[0], rule)
            self.assertEqual(B.gate_pass(gates[rule], ev, alt=True), (True, True, True), rule)   # a mapping would expose it (visibility, not detection)

    def test_t1547_replica_matches_the_live_function(self):
        R.load_live(self.tmp)
        mg = importlib.import_module("detectors.mitre_gap_detectors")
        paths = ["/etc/cron.d/job", "/home/u/.bashrc", "/var/etc/cron.d/x", "/home/u/.profile.d/x", "/etc/systemd/system/a.service", "/etc/rc.local", "/tmp/x", "/etc/crontab", ""]
        for f in paths:
            p, kind = B.t1547_match(mg.T1547_PATHS, f)
            self.assertEqual(p is not None, mg.check_t1547_persistence(f) is not None, f)
        self.assertEqual(B.t1547_match(mg.T1547_PATHS, "/etc/cron.d/job")[1], "prefix")
        self.assertEqual(B.t1547_match(mg.T1547_PATHS, "/var/etc/cron.d/x")[1], "substring")        # PROBE: the leading slash is stripped, so a path anywhere matches
        self.assertEqual(B.t1547_match(mg.T1547_PATHS, "/home/u/.profile.d/x")[1], "substring")

    def test_windows_types_are_counted_as_counterpart_not_as_visible(self):
        _eval(self.tmp)
        _add(self.tmp, [_ev(900, 4010, comm="CURL.EXE", args="-o /tmp/x", type="process_exec", pid=9002, ppid=9000)])
        res = B.run(Args(self.tmp))
        r008 = res["w2"]["rules"]["eval"]["R008"]
        self.assertEqual(r008["type_comm_pass"], 0)                                                # CURL.EXE under process_exec passes neither the type nor the comm gate
        self.assertGreaterEqual(r008["counterpart_type_events"], 1)
        self.assertGreaterEqual(r008["counterpart_after_comm_normalisation"], 1)
        self.assertGreaterEqual(r008["counterpart_with_field"], 1)
        self.assertEqual(r008["stored_hits"], 0)                                                   # nothing detected: only visible after a mapping

    def test_r014_anatomy_names_shell_path_parent_and_where(self):
        _eval(self.tmp)
        _add(self.tmp, [_ev(901, 4005, comm="bash", type="open", file="/tmp/job_123456.sh", pid=9003, ppid=9000, args="")])
        res = B.run(Args(self.tmp))
        w6 = res["w6a"]
        self.assertEqual(w6["gate_events_by_where"].get("attack:impact"), 1)
        g = w6["attack_runs"]["listed"][0]
        self.assertEqual((g["shell"], g["type"], g["path_shape"], g["parent"]), ("bash", "open", "/tmp/job_#.sh", "capture_linux.sh"))
        self.assertEqual(w6["stored_hits_in_tree_eval"], 1)

    def test_t1547_anatomy_shows_types_r017_cannot_see(self):
        _eval(self.tmp)
        _add(self.tmp, [_ev(902, 4006, comm="cat", type="read", file="/etc/systemd/system/x.service", pid=9004, ppid=9000, args=""),
                        _ev(903, 4007, comm="cat", type="write", file="/etc/cron.d/x", pid=9005, ppid=9000, args="")])
        w7 = B.run(Args(self.tmp))["w7a"]
        self.assertEqual(w7["matches_total"], 2)
        self.assertEqual(w7["matches_on_types_r017_never_reads"], 1)
        self.assertEqual(w7["matches_on_types_r017_reads"], 1)
        types = {g["type"]: g["r017_can_see_type"] for g in w7["groups"]}
        self.assertEqual(types, {"read": False, "write": True})

    def test_recovery_tool_table_counts_exe_args_and_cap(self):
        _eval(self.tmp, comm="vssadmin.exe", args="delete shadows /all /quiet")
        _add(self.tmp, [_ev(904, 4008, comm="vssadmin.exe", args="", type="exec", pid=9006, ppid=9000),
                        _ev(905, 4009, comm="WMIC.EXE", args="x" * 55, type="exec", pid=9007, ppid=9000),
                        _ev(906, 4010, comm="bcdedit", args="/enum", type="exec", pid=9008, ppid=9000)])
        w4 = B.run(Args(self.tmp))["w4a"]["by_where_and_tool"]
        v = w4["attack:impact|vssadmin"]
        self.assertEqual((v["events"], v["exec_events"], v["exec_with_args"]), (2, 2, 1))
        self.assertNotIn("comm_exact_anchor_gate", v)                                              # the .exe form fails the live anchor's exact comm test
        self.assertEqual(w4["attack:impact|wmic"]["exec_args_at_cap"], 1)
        self.assertEqual(w4["attack:impact|bcdedit"]["comm_exact_anchor_gate"], 1)

    def test_nothing_written_outside_temp(self):
        home = tempfile.mkdtemp(prefix="lrb_home_")
        old = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            _eval(self.tmp)
            B.run(Args(self.tmp))
        finally:
            os.environ["HOME"] = old if old else ""
        self.assertEqual(os.listdir(home), [])

    def test_refuses_test_split(self):
        _eval(self.tmp, scenario="sim_bulk_file_modify_cmd_t")
        with self.assertRaises(C.CaptureError):
            B.run(Args(self.tmp))

    def test_render_has_sections(self):
        _eval(self.tmp)
        txt = B.render(B.run(Args(self.tmp)))
        for s in ("W2  RULE VISIBILITY", "W6a R014 ANATOMY", "W7a T1547 ANATOMY", "W4a RECOVERY TOOLS", "m40_digest", "LIMITS"):
            self.assertIn(s, txt)


if __name__ == "__main__":
    unittest.main()
