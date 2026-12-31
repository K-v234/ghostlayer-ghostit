"""M4.0a tests: synthetic captures only. The score recorder must change nothing (M4.0 digest identical), detectors run unchanged, missing telemetry is reported not hidden."""
import json
import os
import tempfile
import unittest

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie.test_gie_live_replay import Args, _base, _eval, _ev, _write, HOST, T0


class LiveReplayA(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lra_test_")
        _base(self.tmp)

    def test_instrumentation_changes_nothing(self):
        """The M4.0 result computed inside M4.0a has the same digest as the plain M4.0 run on the same capture."""
        _eval(self.tmp)
        plain = R.run(Args(self.tmp))["digest"]
        with_scores = A.run(Args(self.tmp))["m40_digest"]
        self.assertEqual(plain, with_scores)

    def test_window_scores_identical_with_and_without_recorder(self):
        """Every per-window final score the engine computes is the same whether or not the recorder wraps the scorers."""
        import random
        random.seed(5)
        evs = []
        for i in range(6000):
            evs.append({"type": random.choice(["file_write", "exec", "open"]), "comm": "w%d" % (i % 4), "args": "", "file": "/f/%d" % random.randint(0, 40 if i < 4000 else 4000),
                        "path": "", "pid": 5, "ppid": 1, "uid": 0, "machine_id": "m", "ts": 1.8e9 + i * 0.05, "coalesced": 1, "flags": 0})

        class Tap:
            def __init__(self):
                self.v = []

            def add(self, *a):
                return None

            def note(self, ent, final, anomalous):
                self.v.append((ent, round(final, 12), anomalous))
        plain = R.Layer(self.tmp)
        tap = Tap()
        plain.eng._shadow_tap = tap
        for e in evs:
            plain.feed(dict(e), False)
        rec_layer = A.ReplayA(self.tmp)
        got = []
        orig = rec_layer.rec.note

        def spy(ent, final, anomalous):
            got.append((ent, round(final, 12), anomalous))
            return orig(ent, final, anomalous)
        rec_layer.rec.note = spy
        rec_layer.eng._shadow_tap = rec_layer.rec
        try:
            for e in evs:
                rec_layer.feed(dict(e), False)
        finally:
            rec_layer.close_all()
        self.assertGreater(len(tap.v), 20)
        self.assertEqual(tap.v, got)

    def test_recorder_restores_scorers(self):
        _eval(self.tmp)
        A.run(Args(self.tmp))
        base = __import__("ghost_beh_replay.baseline", fromlist=["EntityBaseline"]).EntityBaseline
        self.assertEqual(base._entity_score.__name__, "_entity_score")        # the wrapper was removed again
        det = __import__("detectors.memory_exploit_detector", fromlist=["x"])
        self.assertTrue(hasattr(det.time, "time") and det.time.time is not R.Clock.now)

    def test_scores_recorded_with_components(self):
        _eval(self.tmp)
        r = A.run(Args(self.tmp))
        c = r["scores"]["counts"]
        self.assertGreater(c["windows"], 50)                          # baseline worker windows were scored
        self.assertIn("baseline", r["scores"]["histograms"])
        self.assertEqual(r["scores"]["note"][:11], "final score")

    def test_mitre_t1490_matches_program_in_cmdline_but_not_exe_form(self):
        _eval(self.tmp, comm="vssadmin", args="delete shadows /all /quiet")
        d = A.run(Args(self.tmp))["detectors"]["MITRE_T1490"]
        self.assertEqual(d["per_family"]["impact"]["attack_attributed_runs"], 1)          # T1490 sees comm + args
        self.assertGreater(d["eligible_events"], 0)
        self.tearDown_state()
        _eval(self.tmp, comm="vssadmin.exe", args="delete shadows /all /quiet")
        d = A.run(Args(self.tmp))["detectors"]["MITRE_T1490"]
        self.assertEqual(d["per_family"]["impact"]["attack_attributed_runs"], 0)          # measured: the .exe form misses the literal pattern

    def tearDown_state(self):
        pass

    def test_missing_telemetry_is_reported_not_benign(self):
        _eval(self.tmp)
        r = A.run(Args(self.tmp))
        self.assertIn("UNSCORABLE", r["static_status"]["C10_identity_pass_the_hash"])
        self.assertIn("BLOCKED", r["static_status"]["C15_entropy_monitor"])
        self.assertIn("NO TELEMETRY", r["detectors"]["C9_MEMORY_EXPLOIT"]["status"])         # no mmap_exec/mprotect rows in the capture
        self.assertEqual(r["detectors"]["MITRE_T1110"]["status"], "NOT EXECUTED")             # no auth_failure rows

    def test_background_hits_are_coincidental_not_attack(self):
        """A hit by a program outside the runner's tree during a run period is not counted as an attack detection."""
        _eval(self.tmp, comm="vssadmin", args="delete shadows /all /quiet")
        rows = [json.loads(x) for x in open(os.path.join(self.tmp, "ee.jsonl"))]
        rows[1]["pid"], rows[1]["ppid"] = 77777, 1                    # detached from the runner tree
        _write(os.path.join(self.tmp, "ee.jsonl"), rows)
        f = A.run(Args(self.tmp))["detectors"]["MITRE_T1490"]["per_family"]["impact"]
        self.assertEqual(f["attack_attributed_runs"], 0)
        self.assertEqual(f["coincidental_only_runs"], 1)

    def test_refuses_test_split(self):
        _eval(self.tmp, scenario="sim_bulk_file_modify_cmd_t")
        with self.assertRaises(C.CaptureError):
            A.run(Args(self.tmp))

    def test_nothing_written_outside_temp(self):
        home = tempfile.mkdtemp(prefix="lra_home_")
        old = os.environ.get("HOME")
        os.environ["HOME"] = home
        try:
            _eval(self.tmp)
            A.run(Args(self.tmp))
        finally:
            os.environ["HOME"] = old if old else ""
        self.assertEqual(os.listdir(home), [])

    def test_hit_detail_names_program_type_and_reason(self):
        """The saved report says which program, event type and reason produced each stored hit, and whether it was in the runner's tree."""
        _eval(self.tmp, comm="vssadmin", args="delete shadows /all /quiet")
        r = A.run(Args(self.tmp))
        m = r["detectors"]["MITRE_T1490"]["matched"]
        self.assertTrue(m)
        self.assertEqual(m[0]["where"], "attack:impact")
        self.assertTrue(m[0]["in_runner_tree"])
        self.assertEqual(m[0]["comm"], "vssadmin")
        self.assertIn("delete shadows", m[0]["example_args"])
        self.assertTrue(m[0]["reason"])
        self.assertIn("matched attack:impact", A.render(r))

    def test_hit_detail_belongs_to_its_own_hit_after_the_baseline_reset(self):
        """A baseline-pass hit must not lend its event type/args/file to an evaluation hit (the stored hit list is reset between the passes)."""
        rows = [json.loads(x) for x in open(os.path.join(self.tmp, "be.jsonl"))]
        rows.append(_ev(99999, 900, comm="vssadmin", args="delete shadows /all /quiet BASEMARK", pid=51, ppid=1, type="exec"))
        rows.sort(key=lambda r: r["ts"])
        _write(os.path.join(self.tmp, "be.jsonl"), rows)
        _eval(self.tmp, comm="vssadmin", args="delete shadows /all /quiet EVALMARK")
        r = A.run(Args(self.tmp))
        self.assertGreater(r["baseline_detector_hits"].get("MITRE_T1490", 0), 0)
        m = r["detectors"]["MITRE_T1490"]["matched"]
        self.assertIn("EVALMARK", m[0]["example_args"])
        self.assertNotIn("BASEMARK", json.dumps(m))

    def test_ema_eligibility_counts_the_types_the_detector_reads(self):
        """Write/rename/unlink events are eligible for the EMA detector even though the export has no flags (old gate counted only open+flags)."""
        _eval(self.tmp)
        d = A.run(Args(self.tmp))["detectors"]["C15_EMA"]
        self.assertGreater(d["eligible_events"], 0)
        self.assertEqual(d["status"], "RAN with eligible telemetry")

    def test_render_has_sections(self):
        _eval(self.tmp)
        txt = A.render(A.run(Args(self.tmp)))
        for s in ("DETECTORS", "BEHAVIOURAL SCORES", "NOT RUN / BLOCKED / UNSCORABLE", "LIMITS", "m40_digest"):
            self.assertIn(s, txt)


if __name__ == "__main__":
    unittest.main()
