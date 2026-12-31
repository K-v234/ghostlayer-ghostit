"""M4.1c replay comparer tests: synthetic captures only. The observer must not change the live replay (digests identical), the ORIGINAL columns must reconcile with the live stored hits and the
raw T1547 matches, and every verdict on the synthetic events must be the one worked out by hand."""
import json
import os
import tempfile
import unittest

from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie.m41c import replay_compare as P
from model_pipeline.gie.test_gie_live_replay import Args, _base, _eval, _ev, _write


def _add(tmp, rows):
    path = os.path.join(tmp, "ee.jsonl")
    cur = [json.loads(x) for x in open(path)]
    cur += rows
    cur.sort(key=lambda r: r["ts"])
    _write(path, cur)


class A_(Args):
    def __init__(self, tmp, **k):
        super().__init__(tmp)
        self.platform = "linux"
        self.skip_detection = k.get("skip_detection", False)
        for n in ("expect_m40", "expect_a"):
            setattr(self, n, k.get(n, ""))
        for n in ("expect_r014_benign", "expect_r014_total", "expect_t1547_benign_ctx", "expect_t1547_total"):
            setattr(self, n, k.get(n))


def build(tmp):
    _base(tmp)
    _eval(tmp)
    _add(tmp, [
        _ev(501, 4005, comm="bash", type="open", file="/tmp/x.sh", pid=9100, ppid=9000, args=""),
        _ev(502, 4006, comm="x.sh", type="exec", file="/tmp/x.sh", pid=9101, ppid=9100, args=""),
        _ev(503, 4010, comm="bash", type="open", file="/tmp/y.sh", pid=9102, ppid=9000, args=""),
        _ev(504, 4012, comm="cat", type="open", file="/etc/cron.d/job", pid=9103, ppid=9000, args=""),
        _ev(505, 4045, comm="bash", type="open", file="/tmp/z.sh", pid=9200, ppid=1, args=""),
        _ev(506, 4050, comm="cat", type="open", file="/etc/systemd/system/u.service", pid=9300, ppid=1, args=""),
        _ev(507, 4051, comm="detection:MITRE_T1547", type="detection", file="Real write to known persistence location: '/etc/systemd/system/u.service'", pid=9301, ppid=1, args=""),
        _ev(508, 4088, comm="worker", type="file_write", file="/tmp/q", pid=9400, ppid=1, args=""),
    ])


class Harness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="m41c_rc_")
        build(self.tmp)
        self.res = P.run(A_(self.tmp))
        self.r = self.res["candidate"]["r014"]["candidates"]

    def test_digests_identical_to_unobserved_replay_and_patch_restored(self):
        orig = A.ReplayA
        plain = A.run(Args(self.tmp))
        res = P.run(A_(self.tmp, expect_m40=plain["m40_digest"], expect_a=plain["digest_a"]))
        self.assertIs(A.ReplayA, orig)
        self.assertEqual((res["m40_digest"], res["digest_a"]), (plain["m40_digest"], plain["digest_a"]))
        self.assertEqual(res["checks"]["m40_digest"]["status"], "PASS")
        self.assertEqual(res["checks"]["digest_a"]["status"], "PASS")

    def test_wrong_expected_digest_fails(self):
        self.assertEqual(P.run(A_(self.tmp, expect_m40="0" * 16))["checks"]["m40_digest"]["status"], "FAIL")

    def test_original_column_reconciles_with_live_stored_hits(self):
        r14 = self.res["candidate"]["r014"]
        self.assertTrue(r14["original_equals_live_per_phase_class"])
        self.assertEqual(r14["raw_firings"], 3)
        self.assertEqual(r14["live_stored_total"], 3)
        self.assertEqual(r14["live_stored_benign_context"] + r14["live_stored_attack_by_path"], r14["live_stored_total"])      # every stored hit is on exactly one side of the Step 0 partition
        d = r14["diagnostics"]; self.assertTrue(d["exec_total"] >= d["exec_tmp_indexed"] >= 1)
        self.assertEqual(self.r["ORIGINAL"]["raw_firings_by_verdict"]["RETAIN"], {"attack": 2, "outside": 1})
        self.assertEqual(self.res["checks"]["r014_original_equals_live"]["status"], "PASS")

    def test_r14_a_sequence_hand_worked(self):
        a = self.r["R14-A"]
        self.assertEqual(a["raw_firings_by_verdict"]["RETAIN"], {"attack": 1})
        self.assertEqual(a["raw_firings_by_verdict"]["REMOVE"], {"attack": 1, "outside": 1})
        self.assertEqual(a["raw_firings_by_verdict"]["UNSCORABLE"], {})
        fam = list(a["attack_recall_by_family"].values())[0]
        self.assertEqual((fam["runs"], fam["detected_retained_only"], fam["detected_if_unscorable_counted"]), (1, 1, 1))
        self.assertIn("REMOVE|no_exec_in_window|attack", a["reasons"])
        self.assertTrue(a["removed_or_unscorable_samples"]["REMOVE|no_exec_in_window"][0]["detail"])

    def test_r14_b_breadth_each_k_is_separate(self):
        for k in (10, 20, 50):
            b = self.r["R14-B(K=%d)" % k]
            self.assertEqual(b["raw_firings_by_verdict"]["REMOVE"], {"attack": 2, "outside": 1})      # one or two paths per process: below every K
            self.assertEqual(list(b["attack_recall_by_family"].values())[0]["detected_retained_only"], 0)

    def test_r14_c_parent_chain(self):
        c = self.r["R14-C"]
        self.assertEqual(self.res["candidate"]["r014"]["parent_comm_by_class"]["attack"], {"capture_linux.sh": 2})
        self.assertEqual(c["raw_firings_by_verdict"]["REMOVE"], {"attack": 2})                                       # parent is the runner script, not a shell
        self.assertEqual(c["raw_firings_by_verdict"]["UNSCORABLE"], {"outside": 1})                                  # parent pid 1 never seen: not judged
        self.assertEqual(c["raw_firings_by_verdict"]["RETAIN"], {})
        fam = list(c["attack_recall_by_family"].values())[0]
        self.assertEqual((fam["detected_retained_only"], fam["detected_if_unscorable_counted"]), (0, 0))

        self.assertEqual(c["stored_retained"], {})                                                                    # UNSCORABLE is not a retained hit
        self.assertEqual(c["stored_retained_or_unscorable"], {"eval|outside": 1})                                     # and is shown separately, never as removed

    def test_t1547_counts_and_verdicts(self):
        t = self.res["candidate"]["t1547"]
        self.assertEqual((t["matches_total"], t["benign_context_total"]), (3, 2))
        c = t["candidates"]
        self.assertEqual(c["ORIGINAL"]["benign_context_by_verdict"], {"RETAIN": 2, "REMOVE": 0, "UNSCORABLE": 0})
        self.assertEqual(c["T-A"]["benign_context_by_verdict"], {"RETAIN": 1, "REMOVE": 1, "UNSCORABLE": 0})
        self.assertEqual(c["T-B"]["benign_context_by_verdict"], {"RETAIN": 1, "REMOVE": 1, "UNSCORABLE": 0})
        self.assertEqual(c["T-C"]["benign_context_by_verdict"], {"RETAIN": 1, "REMOVE": 1, "UNSCORABLE": 0})
        self.assertEqual(c["T-D"]["benign_context_by_verdict"], {"RETAIN": 0, "REMOVE": 0, "UNSCORABLE": 2})
        self.assertFalse(t["flags_observed"])

    def test_expectation_checks(self):
        ok = P.run(A_(self.tmp, expect_r014_benign=1, expect_r014_total=3, expect_t1547_benign_ctx=2, expect_t1547_total=3))
        self.assertEqual({k: v["status"] for k, v in ok["checks"].items() if k.startswith(("r014_b", "r014_t", "t1547"))}, {"r014_benign_stored": "PASS", "r014_total_stored": "PASS", "t1547_benign_context": "PASS", "t1547_total": "PASS"})
        bad = P.run(A_(self.tmp, expect_t1547_total=4))
        self.assertEqual(bad["checks"]["t1547_total"]["status"], "FAIL")

    def test_skip_detection_is_separate_and_counted(self):
        o, s = self.res, P.run(A_(self.tmp, skip_detection=True))
        self.assertEqual((o["reference"], s["reference"]), ("O", "S"))
        self.assertEqual(s["candidate"]["skipped_detection_records"], {"eval|detection": 1})
        self.assertEqual((s["candidate"]["t1547"]["matches_total"], s["candidate"]["t1547"]["benign_context_total"]), (2, 1))
        self.assertEqual(o["candidate"]["skipped_detection_records"], {})

    def test_deterministic_and_limits_reported(self):
        self.assertEqual(self.res["digest_e"], P.run(A_(self.tmp))["digest_e"])
        self.assertTrue(any("Fewer alerts is not better detection" in x for x in self.res["candidate"]["limits"]))
        self.assertTrue(any("D-E1" in x for x in self.res["candidate"]["limits"]))

    def test_render_runs(self):
        self.assertIn("R14-A", P.render(self.res))


if __name__ == "__main__":
    unittest.main()
