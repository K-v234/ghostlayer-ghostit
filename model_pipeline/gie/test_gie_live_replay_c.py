"""M4.1a.1 tests: synthetic captures only. The variant must remove exactly the type=detection records, change nothing else, restore the module patches,
and the difference tool must flag exactly the changed leaves."""
import json
import os
import tempfile
import unittest

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie import live_replay_c as V
from model_pipeline.gie.test_gie_live_replay import Args, _base, _eval, _ev, _write

DESC = "Real write to known persistence location: '/etc/systemd/system/x.service'"


def _add(tmp, rows):
    path = os.path.join(tmp, "ee.jsonl")
    cur = [json.loads(x) for x in open(path)]
    cur += rows
    cur.sort(key=lambda r: r["ts"])
    _write(path, cur)


def _t1547_hits(res):
    d = res["detectors"]
    keys = [k for k in d if "1547" in k]
    return sum((d[k].get("raw_hits") or d[k].get("hits") or 0) if isinstance(d[k], dict) else 0 for k in keys), keys


class LiveReplayC(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lrc_test_")
        _base(self.tmp)
        _eval(self.tmp)

    def test_variant_equals_original_when_no_detection_records(self):
        """Nothing to leave out: the variant reproduces the M4.0 and M4.0a digests exactly, and the module patches are restored."""
        _add(self.tmp, [_ev(930, 4012, comm="bash", type="open", file="/tmp/keep_me.sh", pid=9030, ppid=9000, args=""),
                        _ev(931, 4013, comm="cat", type="open", file="/etc/systemd/system/y.service", pid=9031, ppid=9000, args="")])   # other types must survive untouched
        orig_rep, orig_sum = A.ReplayA, R.summarise
        plain = A.run(Args(self.tmp))
        res = V.run(Args(self.tmp))
        self.assertIs(A.ReplayA, orig_rep)
        self.assertIs(R.summarise, orig_sum)
        self.assertEqual(res["m40_digest"], plain["m40_digest"])
        self.assertEqual(res["digest_a"], plain["digest_a"])
        self.assertEqual(res["variant"]["skipped"], {})

    def test_detection_record_is_left_out_and_counted(self):
        _add(self.tmp, [_ev(920, 4010, comm="detection:MITRE_T1547", type="detection", file=DESC, pid=9020, ppid=9000, args=""),
                        _ev(921, 4011, comm="agentdet", type="detection", file="x", pid=9021, ppid=9000, args="")])
        plain = A.run(Args(self.tmp))
        res = V.run(Args(self.tmp))
        self.assertEqual(res["variant"]["skipped"], {"eval|engine_style": 1, "eval|other": 1})
        n_plain, keys = _t1547_hits(plain)
        n_var, _ = _t1547_hits(res)
        self.assertTrue(keys, "T1547 detector entry expected in the original result")
        self.assertGreater(n_plain, n_var)                         # the detection record's description matched T1547 in the original replay, not in the variant
        self.assertEqual(res["engine"]["events"] + 2, plain["engine"]["events"])

    def test_compare_flags_only_changed_leaves(self):
        _add(self.tmp, [_ev(920, 4010, comm="detection:MITRE_T1547", type="detection", file=DESC, pid=9020, ppid=9000, args="")])
        plain = A.run(Args(self.tmp))
        ref = os.path.join(self.tmp, "ref_a.json")
        json.dump(plain, open(ref, "w"), default=str)
        a = Args(self.tmp)
        a.ref_a = ref
        res = V.run(a)
        c = res["compare"]["a"]
        self.assertGreater(c["leaves_changed"], 0)
        self.assertLess(c["leaves_changed"], c["leaves_compared"])
        paths = [x["path"] for x in c["changed_top"]]
        self.assertTrue(any("/engine/events" in p for p in paths))
        self.assertEqual(res["compare"]["a"]["reference_digest_a"], plain["digest_a"])

    def test_diff_function(self):
        n, ch = V.diff({"a": {"x": 1, "y": [1, 2]}, "b": 5}, {"a": {"x": 2, "y": [1, 2]}, "b": 5}, ("a", "b"))
        self.assertEqual(n, 4)
        self.assertEqual(ch, [("/a/x", 1, 2)])

    def test_reference_files_are_only_read(self):
        ref = os.path.join(self.tmp, "ref_m40.json")
        plain = R.run(Args(self.tmp))
        json.dump(plain, open(ref, "w"), default=str)
        before = open(ref, "rb").read()
        a = Args(self.tmp)
        a.ref_m40 = ref
        res = V.run(a)
        self.assertEqual(open(ref, "rb").read(), before)
        self.assertEqual(res["compare"]["m40"]["leaves_changed"], 0)
        self.assertEqual(res["compare"]["m40"]["reference_digest"], plain["digest"])

    def test_nothing_written_outside_temp(self):
        home = tempfile.mkdtemp(prefix="lrc_home_")
        old = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            V.run(Args(self.tmp))
        finally:
            os.environ["HOME"] = old if old else ""
        self.assertEqual(os.listdir(home), [])

    def test_refuses_test_split(self):
        _eval(self.tmp, scenario="sim_bulk_file_modify_cmd_t")
        with self.assertRaises(C.CaptureError):
            V.run(Args(self.tmp))

    def test_render_has_sections(self):
        _add(self.tmp, [_ev(920, 4010, comm="detection:MITRE_T1547", type="detection", file=DESC, pid=9020, ppid=9000, args="")])
        txt = V.render(V.run(Args(self.tmp)))
        for s in ("RECORDS LEFT OUT", "by comm", "LIMITS", "digest_c"):
            self.assertIn(s, txt)


if __name__ == "__main__":
    unittest.main()
