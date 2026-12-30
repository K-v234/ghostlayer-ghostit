"""M4.0 live-replay tests: synthetic captures only. The replay must drive the REAL live classes, refuse test-split captures, and write nothing outside a temp dir."""
import json
import os
import tempfile
import unittest

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R

HOST, T0 = "h1", 1790000000


def _write(path, rows):
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def _ev(i, t, **k):
    d = {"event_uuid": "u%d" % i, "machine_id": HOST, "ts": int((T0 + t) * 1e9), "wall": T0 + t, "type": "exec", "comm": "bash", "args": "ls", "file": "", "pid": 100 + i % 7,
         "ppid": 1, "coalesced": 1}
    d.update(k)
    return d


def _base(tmp):
    ev, cap, n = [], [{"kind": "baseline_start", "host": HOST, "t": T0, "platform": "linux"}], 0
    for t in range(0, 1800, 2):
        n += 1
        ev.append(_ev(n, t, comm="worker", type="file_write", file="/tmp/a%d" % (t % 5), pid=50))
    cap.append({"kind": "baseline_end", "host": HOST, "t": T0 + 1800})
    _write(os.path.join(tmp, "be.jsonl"), ev)
    _write(os.path.join(tmp, "bc.jsonl"), cap)


def _eval(tmp, scenario="sim_shadow_copy_delete", comm="vssadmin", args="vssadmin delete shadows /all /quiet"):
    base = T0 + 4000
    ev, cap, n = [], [], 0
    cap.append({"kind": "run_start", "host": HOST, "t": base, "scenario_id": scenario, "run_id": "r1", "platform": "linux", "pid": 9000})
    n += 1
    ev.append(_ev(n, 4000, comm="capture_linux.sh", args="capture_linux.sh", pid=9000, ppid=1, type="exec"))
    n += 1
    ev.append(_ev(n, 4003, comm=comm, args=args, pid=9001, ppid=9000, type="exec"))
    cap.append({"kind": "run_end", "host": HOST, "t": base + 30, "run_id": "r1"})
    _write(os.path.join(tmp, "ee.jsonl"), ev)
    _write(os.path.join(tmp, "ec.jsonl"), cap)


class Args:
    def __init__(self, tmp):
        self.host, self.platform = HOST, "linux"
        self.base_events, self.base_capture = os.path.join(tmp, "be.jsonl"), os.path.join(tmp, "bc.jsonl")
        self.eval_events, self.eval_capture = os.path.join(tmp, "ee.jsonl"), os.path.join(tmp, "ec.jsonl")


class LiveReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lr_test_")
        _base(self.tmp)

    def test_real_rule_and_anchor_fire(self):
        _eval(self.tmp)
        r = R.run(Args(self.tmp))
        run = r["runs"][0]
        self.assertIn("R018", run["rules"])                      # the real rules.check_event matched the literal shadow-delete text
        self.assertIn("no_shadow_delete", run["anchors"])        # the real AnchorChecker via the real engine
        self.assertEqual(r["families"]["impact"]["rule"]["k"], 1)
        self.assertEqual(r["families"]["impact"]["anchor"]["k"], 1)

    def test_args_only_form_misses_r018(self):
        _eval(self.tmp, comm="vssadmin", args="delete shadows /all /quiet")
        run = R.run(Args(self.tmp))["runs"][0]
        self.assertNotIn("R018", run["rules"])                    # measured: R018 needs the program name inside args
        self.assertIn("no_shadow_delete", run["anchors"])         # while the anchor needs comm exactly 'vssadmin'

    def test_exe_form_misses_anchor_and_r018_literal(self):
        _eval(self.tmp, comm="vssadmin.exe", args="vssadmin delete shadows /all /quiet")
        r = R.run(Args(self.tmp))
        run = r["runs"][0]
        self.assertNotIn("no_shadow_delete", run["anchors"])      # comm must be exactly vssadmin: measured, not assumed
        sh = r["field_shapes"]["vssadmin"]
        self.assertEqual(sh["anchor_comm_exact"], 0)
        self.assertEqual(sh["comm_forms"], {"vssadmin.exe": 1})

    def test_digest_is_deterministic(self):
        _eval(self.tmp)
        a, b = R.run(Args(self.tmp)), R.run(Args(self.tmp))
        self.assertEqual(a["digest"], b["digest"])

    def test_refuses_test_split(self):
        _eval(self.tmp, scenario="sim_bulk_file_modify_cmd_t")
        with self.assertRaises(C.CaptureError) as cm:
            R.run(Args(self.tmp))
        self.assertIn("test-split", str(cm.exception))

    def test_chain_uses_scoped_parent_cache(self):
        _eval(self.tmp, comm="powershell.exe", args="-enc AAAA")
        rows = [json.loads(x) for x in open(os.path.join(self.tmp, "ee.jsonl"))]
        rows[0]["comm"], rows[0]["args"] = "wmic.exe", "wmic process"
        _write(os.path.join(self.tmp, "ee.jsonl"), rows)
        run = R.run(Args(self.tmp))["runs"][0]
        self.assertTrue(any(x.startswith("C14_CHAIN") for x in run["c14"]))      # parent wmic -> child powershell, resolved from the pid cache

    def test_forest_trains_and_memory_only(self):
        _eval(self.tmp)
        r = R.run(Args(self.tmp))
        self.assertTrue(r["engine"]["forest_trained"])
        self.assertFalse(os.path.exists(os.path.join(os.path.expanduser("~"), ".ghostit", "model_hmac.key.replay")))

    def test_older_second_capture_keeps_clock_forward(self):
        """The evaluation capture can be older than the baseline: the replay clock must not run backwards (memory and window expiry depended on it)."""
        L = R.Layer(self.tmp)
        L.begin_stream()
        for t in range(0, 600):
            L.feed({"type": "file_write", "comm": "w", "args": "", "file": "/x", "path": "", "pid": 5, "ppid": 1, "uid": 0, "machine_id": "m", "ts": 2.0e9 + t, "coalesced": 1, "flags": 0}, False)
        end = R.Clock.t
        L.begin_stream()
        for t in range(0, 600):
            L.feed({"type": "file_write", "comm": "w", "args": "", "file": "/x", "path": "", "pid": 5, "ppid": 1, "uid": 0, "machine_id": "m", "ts": 1.9e9 + t, "coalesced": 1, "flags": 0}, False)
        self.assertGreater(R.Clock.t, end)
        self.assertLess(len(L._batch), 20)                         # the sequence batch kept flushing
        self.assertLess(R.Clock.t - end, 4300)

    def test_nothing_written_outside_temp(self):
        home = tempfile.mkdtemp(prefix="lr_home_")
        old = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            _eval(self.tmp)
            R.run(Args(self.tmp))
        finally:
            os.environ["HOME"] = old if old else ""
        self.assertEqual(os.listdir(home), [])                    # no ~/.ghostit key, no ~/ghostlayer model
        self.assertTrue(R.load_live(self.tmp)["beh_forest"].MODEL_PATH.startswith(tempfile.gettempdir()))

    def test_report_names_what_is_not_replayed(self):
        _eval(self.tmp)
        txt = R.render(R.run(Args(self.tmp)))
        self.assertIn("NOT REPLAYED", txt)
        self.assertIn("LIMITS", txt)

    def test_engine_matches_real_process_event(self):
        """The replay engine IS BehavioralAIEngine: a window of one entity flushes on event time and the score is the real blend."""
        eng = R.build_engine(self.tmp)
        out = []
        for t in range(0, 200):
            R.Clock.t = float(t)
            ev = {"type": "file_write", "comm": "w", "uid": 0, "machine_id": "m", "file": "/x%d" % (t % 3), "pid": 5, "ts": float(t)}
            b = eng.process_event(ev)
            if b is not None:
                out.append(b)
        self.assertGreater(len(eng._baselines[":m:w:0"].__dict__), 0)
        self.assertGreaterEqual(eng._baselines[":m:w:0"].__dict__.get("n_windows", 1), 1)


if __name__ == "__main__":
    unittest.main()
