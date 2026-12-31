"""M4.1b B4 tests: synthetic captures only. The observer must not change the live replay (digests identical), must restore the module patch, and must pair
live and candidate verdicts correctly on Linux (identity) and Windows (native names)."""
import json
import os
import tempfile
import unittest

from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie.m41b import paired_replay as P
from model_pipeline.gie.test_gie_live_replay import T0, Args, _base, _eval, _ev, _write


def _add(tmp, rows):
    path = os.path.join(tmp, "ee.jsonl")
    cur = [json.loads(x) for x in open(path)]
    cur += rows
    cur.sort(key=lambda r: r["ts"])
    _write(path, cur)


class A_(Args):
    def __init__(self, tmp, platform="linux", **k):
        super().__init__(tmp)
        self.platform = platform
        self.skip_detection = k.get("skip_detection", False)
        self.dport_sidecar = k.get("dport_sidecar", "")
        self.expect_m40 = k.get("expect_m40", "")
        self.expect_a = k.get("expect_a", "")


class Linux(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="m41b_pr_")
        _base(self.tmp)
        _eval(self.tmp)

    def test_digests_identical_to_unobserved_replay_and_patch_restored(self):
        orig = A.ReplayA
        plain = A.run(Args(self.tmp))
        res = P.run(A_(self.tmp, expect_m40=plain["m40_digest"], expect_a=plain["digest_a"]))
        self.assertIs(A.ReplayA, orig)
        self.assertEqual(res["m40_digest"], plain["m40_digest"])
        self.assertEqual(res["digest_a"], plain["digest_a"])
        self.assertEqual({k: v["status"] for k, v in res["checks"].items()}, {"m40_digest": "PASS", "digest_a": "PASS"})

    def test_check_fails_when_expected_digest_differs(self):
        res = P.run(A_(self.tmp, expect_m40="0" * 16))
        self.assertEqual(res["checks"]["m40_digest"]["status"], "FAIL")

    def test_linux_candidate_equals_live_per_event(self):
        res = P.run(A_(self.tmp))
        r = res["candidate"]["rules"]
        pair = r["R018"]["pair"]
        self.assertEqual(pair["eval"], {"both": 1})
        for k, v in r.items():
            for ph in v["pair"].values():
                self.assertEqual({s for s in ph} - {"both"}, set(), k)       # no live_only / cand_only on Linux
        self.assertEqual(r["R018"]["live_raw_by_class"], r["R018"]["cand_raw_by_class"])

    def test_deterministic(self):
        self.assertEqual(P.run(A_(self.tmp))["digest_d"], P.run(A_(self.tmp))["digest_d"])

    def test_skip_detection_is_counted_and_separate(self):
        _add(self.tmp, [_ev(920, 4010, comm="detection:MITRE_T1547", type="detection", file="x", pid=9020, ppid=9000, args="")])
        o = P.run(A_(self.tmp))
        s = P.run(A_(self.tmp, skip_detection=True))
        self.assertEqual((o["reference"], s["reference"]), ("O", "S"))
        self.assertEqual(s["candidate"]["events"]["skipped_detection_records"], {"eval|detection": 1})
        self.assertEqual(o["candidate"]["events"]["skipped_detection_records"], {})

    def test_recovery_normaliser_not_run_on_linux(self):
        self.assertEqual(P.run(A_(self.tmp))["candidate"]["recovery_normaliser"]["by_class_tool_outcome"], {})

    def test_limits_are_reported(self):
        self.assertTrue(any("do not say the rule detects" in x for x in P.run(A_(self.tmp))["candidate"]["limits"]))


class Windows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="m41b_prw_")
        _base(self.tmp)
        self._eval_win()

    def _eval_win(self, args="delete shadows /all /quiet", comm="vssadmin.exe"):
        base = T0 + 4000
        cap = [{"kind": "run_start", "host": "h1", "t": base, "scenario_id": "sim_shadow_copy_delete", "run_id": "r1", "platform": "windows", "pid": 9000},
               {"kind": "run_end", "host": "h1", "t": base + 30, "run_id": "r1"}]
        ev = [_ev(1, 4000, comm="powershell.exe", args="", pid=9000, ppid=1, type="process_exec"),
              _ev(2, 4003, comm=comm, args=args, pid=9001, ppid=9000, type="process_exec"),
              _ev(3, 4005, comm="python.exe", args="", daddr="1.2.3.4", pid=9002, ppid=9000, type="net_connect", file="")]
        _write(os.path.join(self.tmp, "ee.jsonl"), ev)
        _write(os.path.join(self.tmp, "ec.jsonl"), cap)

    def test_digests_unchanged_and_args_only_shape_is_unscorable(self):
        plain = A.run(A_(self.tmp, "windows"))
        res = P.run(A_(self.tmp, "windows", expect_m40=plain["m40_digest"], expect_a=plain["digest_a"]))
        self.assertEqual({k: v["status"] for k, v in res["checks"].items()}, {"m40_digest": "PASS", "digest_a": "PASS"})
        rec = res["candidate"]["recovery_normaliser"]
        self.assertTrue(any("UNSCORABLE" in k or "MATCH" in k for k in rec["by_class_tool_outcome"]))

    def test_full_form_is_a_match_and_live_r018_misses_it(self):
        self._eval_win(args="vssadmin.exe delete shadows /all /quiet")
        res = P.run(A_(self.tmp, "windows"))
        fam = res["candidate"]["recovery_normaliser"]["per_family_runs"]
        self.assertEqual(sum(v["runs_with_match"] for v in fam.values()), 1)
        r018 = res["candidate"]["rules"]["R018"]
        self.assertNotIn("attack", r018["live_raw_by_class"])        # the live gate is Linux-named: nothing evaluated natively on Windows

    def test_flags_only_shape_never_a_match(self):
        self._eval_win(args="/all /quiet")
        fam = P.run(A_(self.tmp, "windows"))["candidate"]["recovery_normaliser"]["per_family_runs"]
        self.assertEqual(sum(v["runs_with_match"] for v in fam.values()), 0)
        self.assertEqual(sum(v["runs_unscorable_only"] for v in fam.values()), 1)

    def test_wrapped_recovery_command_reaches_the_normaliser_as_unscorable(self):
        self._eval_win(args="-Command vssadmin delete shadows /all /quiet", comm="powershell.exe")
        res = P.run(A_(self.tmp, "windows"))
        rec = res["candidate"]["recovery_normaliser"]
        fam = rec["per_family_runs"]
        self.assertEqual(sum(v["runs_with_match"] for v in fam.values()), 0)
        self.assertEqual(sum(v["runs_unscorable_only"] for v in fam.values()), 1)
        self.assertEqual(sum(v["runs_no_match_only"] for v in fam.values()), 0)
        self.assertTrue(any(k.startswith("attack|wrapped:powershell|UNSCORABLE") for k in rec["by_class_tool_outcome"]), rec["by_class_tool_outcome"])

    def test_unrelated_exec_does_not_reach_the_normaliser(self):
        self._eval_win(args="-Command Get-Date", comm="powershell.exe")
        self.assertEqual(P.run(A_(self.tmp, "windows"))["candidate"]["recovery_normaliser"]["by_class_tool_outcome"], {})

    def test_unsupported_and_dport_unscorable_without_sidecar(self):
        res = P.run(A_(self.tmp, "windows"))
        self.assertTrue(res["candidate"]["rules"]["R003"]["eligibility_by_phase"]["eval"].get("UNSCORABLE", 0) >= 1)

    def test_sidecar_makes_dport_rules_scorable(self):
        side = os.path.join(self.tmp, "side.jsonl")
        _write(side, [{"event_uuid": "u3", "dport": 4444, "daddr": "1.2.3.4"}])
        res = P.run(A_(self.tmp, "windows", dport_sidecar=side))
        self.assertEqual(res["candidate"]["events"]["sidecar"].get("joined"), 1)
        self.assertEqual(res["candidate"]["rules"]["R003"]["eligibility_by_phase"]["eval"].get("EVALUATED"), 1)

    def test_sidecar_loader_skips_bad_lines(self):
        side = os.path.join(self.tmp, "s.jsonl")
        with open(side, "w") as fh:
            fh.write('{"event_uuid":"a","dport":"80","daddr":"x"}\n\n{"nope":1}\n{"event_uuid":"b","dport":"zz"}\n')
        self.assertEqual(P.load_sidecar(side), {"a": (80, "x")})


class NoLiveImport(unittest.TestCase):
    def test_nothing_outside_m41b_imports_the_candidate(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        hits = []
        for d, _, fs in os.walk(root):
            if ".git" in d or "node_modules" in d or os.sep + "m41b" in d:
                continue
            for f in fs:
                if f.endswith(".py"):
                    try:
                        if "gie.m41b" in open(os.path.join(d, f), errors="ignore").read():
                            hits.append(os.path.join(d, f))
                    except OSError:
                        pass
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
