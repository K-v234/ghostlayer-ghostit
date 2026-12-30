import json
import math
import os
import shutil
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import family_eval as F
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie.test_gie_family_eval import HOST, ROOT, T0, mk_events, write

MODEL = RE.DEFAULT_MODEL


def _test_scenario():
    """Any scenario id whose split is 'test' in the Windows catalogue."""
    return next(s["id"] for s in F.catalogue()["scenarios"] if s.get("split") == "test" and "windows" in (s.get("platforms") or ["windows"]))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        rng = np.random.default_rng(3)
        self.tr_ev, self.tr_cap = os.path.join(self.d, "tr.jsonl"), os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, mk_events(rng, T0, 160))
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 160 * 15 + 1}])
        E0 = T0 + 100000
        self.E0 = E0
        self.ev_ev, self.ev_cap = os.path.join(self.d, "ev.jsonl"), os.path.join(self.d, "evc.jsonl")
        write(self.ev_ev, mk_events(np.random.default_rng(4), E0, 120, attack_buckets=(62, 64, 66)))
        write(self.ev_cap, [
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 - 1},
            {"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 + 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1", "pid": ROOT},
            {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + 70 * 15 - 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1"},
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 + 90 * 15 + 0.5}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 120 * 15 - 0.5}])
        self.bc, self.ec = os.path.join(self.d, "base.cache.jsonl"), os.path.join(self.d, "eval.cache.jsonl")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def build_both(self):
        RC.build(self.tr_ev, self.tr_cap, HOST, "linux", "baseline", self.bc)
        RC.build(self.ev_ev, self.ev_cap, HOST, "linux", "eval", self.ec)


class Cache(Base):
    def test_v1_vector_is_what_the_live_extractor_builds_from_the_same_events(self):
        self.build_both()
        h, wins = RC.load(self.bc)
        V1 = RC._v1_module()
        self.assertEqual(h["v1_names"], list(V1.BEHAVIORAL_FEATURES))
        w = wins[5]
        events = [e for e in F.iter_events(self.tr_ev, HOST) if w["ws"] <= e["ts"] < w["ws"] + F.WINDOW_S and e.get("comm") == "busy"]
        fw = V1.FeatureWindow(entity_id="busy:0", window_start=w["ws"], window_sec=F.WINDOW_S)
        for e in events:
            fw.add_event(e)
        self.assertEqual(w["v1"]["busy:0"], fw.to_vector())
        self.assertEqual(len(w["v1"]["busy:0"]), 17)
        self.assertAlmostEqual(w["v1"]["busy:0"][0], len(events) / 0.25)      # proc_spawn_rate: events per minute over a 15 s window
        self.assertEqual(set(w["v1"]), {"busy:0", "cron:0", "agent:0"})        # one entity per program name

    def test_labels_runs_and_hashes_are_recorded_and_sources_untouched(self):
        before = {p: RC.file_sha256(p) for p in (self.tr_ev, self.tr_cap, self.ev_ev, self.ev_cap)}
        self.build_both()
        for p, s in before.items():
            self.assertEqual(RC.file_sha256(p), s)
        h, wins = RC.load(self.ec)
        self.assertEqual(h["events"]["sha256"], before[self.ev_ev])
        self.assertEqual(h["capture"]["sha256"], before[self.ev_cap])
        self.assertEqual(h["counts"]["runs"], 1)
        self.assertGreater(h["counts"]["malicious"], 0)
        self.assertEqual(RC.verify_sources(h, self.ev_ev, self.ev_cap), [])
        with open(self.ev_ev, "a") as fh:
            fh.write("\n")
        self.assertTrue(RC.verify_sources(h, self.ev_ev, self.ev_cap))
        self.assertTrue(all(w["split"] in ("dev", "all") for w in wins))
        self.assertTrue(all(len(w["v1"]) > 0 for w in wins))

    def test_existing_cache_is_never_overwritten(self):
        self.build_both()
        with self.assertRaises(RC.CacheError):
            RC.build(self.tr_ev, self.tr_cap, HOST, "linux", "baseline", self.bc)
        with self.assertRaises(RC.CacheError):
            RC.build(self.tr_ev, self.tr_cap, HOST, "linux", "baseline", self.tr_ev, force=True)      # a source file is never an output

    def test_a_capture_with_a_test_split_scenario_is_refused_before_any_event_is_read(self):
        sid = _test_scenario()
        cap = os.path.join(self.d, "testcap.jsonl")
        write(cap, [{"kind": "run_start", "host": HOST, "platform": "windows", "t": T0, "scenario_id": sid, "run_id": "t1", "pid": 1},
                    {"kind": "run_end", "host": HOST, "platform": "windows", "t": T0 + 60, "scenario_id": sid, "run_id": "t1"}])
        out = os.path.join(self.d, "never.jsonl")
        with self.assertRaises(RC.CacheError) as cm:
            RC.build(os.path.join(self.d, "missing_events.jsonl"), cap, HOST, "windows", "eval", out)      # the events file does not even exist: it was not opened
        self.assertIn("test", str(cm.exception))
        self.assertFalse(os.path.exists(out))

    def test_load_refuses_a_wrong_schema_a_wrong_count_and_a_wrong_vector_length(self):
        self.build_both()
        lines = open(self.bc).read().split("\n")
        h = json.loads(lines[0])
        for edit, label in ((lambda x: dict(x, schema="other"), "schema"), (lambda x: dict(x, n_windows=x["n_windows"] + 1), "count"),
                            (lambda x: dict(x, v1_names=x["v1_names"][:-1] + ["x"]), "names")):
            bad = os.path.join(self.d, "bad_%s.jsonl" % label)
            open(bad, "w").write("\n".join([json.dumps(edit(h))] + lines[1:]))
            with self.assertRaises(RC.CacheError, msg=label):
                RC.load(bad)
        w = json.loads(lines[1])
        k = next(iter(w["v1"]))
        w["v1"][k] = w["v1"][k][:16]
        bad = os.path.join(self.d, "bad_len.jsonl")
        open(bad, "w").write("\n".join([lines[0], json.dumps(w)] + lines[2:]))
        with self.assertRaises(RC.CacheError):
            RC.load(bad)


class E0(Base):
    def setUp(self):
        super().setUp()
        self.build_both()
        self.bh, self.bw = RC.load(self.bc)
        self.eh, self.ew = RC.load(self.ec)

    def test_scores_equal_an_independent_run_of_the_shipped_model_with_the_runtime_formula(self):
        import onnxruntime as ort
        sess = ort.InferenceSession(MODEL, providers=["CPUExecutionProvider"])
        cand = RE.LiveIsolationForest(MODEL)
        self.assertFalse(cand.describe()["model_carries_offset"])        # the shipped file has no ghost_offset: the legacy scale applies, and the report says so
        w = self.ew[70]
        got = cand.entity_scores(w)
        self.assertTrue(got)
        for ent, vec in w["v1"].items():
            out = sess.run(None, {"X": np.array([vec], dtype=np.float32)})
            raw = float(out[1].flat[0])
            self.assertAlmostEqual(got[ent], max(0.0, min(1.0, 1.0 - (raw + 0.5))), places=6)

    def test_report_states_what_was_and_was_not_done(self):
        res, bh, eh = RE.run_e0(self.bc, self.ec, MODEL, [20, 50])
        text = RE.render(res, bh, eh)
        self.assertIn("signature cryptographically verified here: NO", text)
        self.assertIn("hash matches signed manifest: True", text)
        self.assertIn("synthetic", " ".join(res["limits"]))
        self.assertIn("approximate", res["candidate"]["scale_note"])
        for k in ("auroc", "pr_auc"):
            self.assertIn(k, res["ranking"])
        self.assertEqual(len(res["feature_activity"]), 17)
        self.assertIn("single_vector_ms", res["cost"])

    def test_labels_never_change_a_score(self):
        cand = RE.LiveIsolationForest(MODEL)
        a = RE.evaluate(cand, self.bw, self.ew, [50])
        flipped = [dict(w, label=("benign" if w["label"] == "malicious" else "malicious")) for w in self.ew]
        b = RE.evaluate(RE.LiveIsolationForest(MODEL), self.bw, flipped, [50])
        self.assertEqual(a["score_digest"], b["score_digest"])

    def test_threshold_comes_from_the_baseline_calibration_blocks_only(self):
        cand = RE.LiveIsolationForest(MODEL)
        a = RE.evaluate(cand, self.bw, self.ew, [50])
        wild = [dict(w, v1={k: [x * 1000.0 for x in v] for k, v in w["v1"].items()}) for w in self.ew]
        b = RE.evaluate(RE.LiveIsolationForest(MODEL), self.bw, wild, [50])
        self.assertEqual(a["budgets"]["50"]["threshold"], b["budgets"]["50"]["threshold"])
        fit, cal = F.split_baseline(self.bw, "blocks")
        scale = lambda ws: {id(w) for w in ws}
        def perturbed(group):
            ids = scale(group)
            return [dict(w, v1={k: [x * 50.0 + 3.0 for x in v] for k, v in w["v1"].items()}) if id(w) in ids else w for w in self.bw]
        c0 = RE.LiveIsolationForest(MODEL)
        t_fit = RE.evaluate(c0, perturbed(fit), self.ew, [50])["budgets"]["50"]["threshold"]
        t_cal = RE.evaluate(RE.LiveIsolationForest(MODEL), perturbed(cal), self.ew, [50])["budgets"]["50"]["threshold"]
        self.assertEqual(t_fit, a["budgets"]["50"]["threshold"])       # the fit blocks never set the threshold
        self.assertNotEqual(t_cal, a["budgets"]["50"]["threshold"])    # the calibration blocks do
        c = RE.LiveIsolationForest(MODEL)
        thr, _ = F.threshold_for_budget(c.score_windows(cal), len(cal) * F.WINDOW_S, 50)
        self.assertEqual(a["budgets"]["50"]["threshold"], thr)

    def test_tied_scores_collapse_budgets_and_the_report_says_so_without_changing_numbers(self):
        class Flat(RE.Candidate):
            name = "flat"
            def score_windows(self, ws):
                return [0.5 if i % 7 else 0.9 for i, _ in enumerate(ws)]      # most windows tie
        res = RE.evaluate(Flat(), self.bw, self.ew, [20, 50, 200])
        thr = {n: b["threshold"] for n, b in res["budgets"].items()}
        self.assertEqual(len(set(thr.values())), 1)
        text = " ".join(res["budget_table_notes"])
        self.assertIn("NOT separate operating points", text)
        self.assertIn("score exactly the threshold", text)
        for b in res["budgets"].values():
            self.assertGreater(b["calibration_windows_tied_at_threshold"], 1)
            self.assertIn("eval_attack_tied_at_threshold", b)
        # the numbers are those of the unchanged rule: strict 'above the threshold' on the calibration ranking
        fit, cal = F.split_baseline(self.bw, "blocks")
        t, _ = F.threshold_for_budget(Flat().score_windows(cal), len(cal) * F.WINDOW_S, 20)
        self.assertEqual(thr["20"], t)

    def test_distinct_budgets_give_no_warning_about_shared_thresholds(self):
        class Ramp(RE.Candidate):
            name = "ramp"
            def score_windows(self, ws):
                return [i / 1000.0 for i, _ in enumerate(ws)]
        res = RE.evaluate(Ramp(), self.bw, self.ew, [200, 1000])
        self.assertNotIn("NOT separate", " ".join(res["budget_table_notes"]))

    def test_the_model_file_and_its_folder_are_not_changed(self):
        folder = os.path.dirname(MODEL)
        before = {n: RC.file_sha256(os.path.join(folder, n)) for n in sorted(os.listdir(folder)) if os.path.isfile(os.path.join(folder, n))}
        RE.run_e0(self.bc, self.ec, MODEL, [50])
        after = {n: RC.file_sha256(os.path.join(folder, n)) for n in sorted(os.listdir(folder)) if os.path.isfile(os.path.join(folder, n))}
        self.assertEqual(before, after)

    def test_a_model_that_does_not_match_its_manifest_is_refused(self):
        d = os.path.join(self.d, "m")
        os.makedirs(d)
        for n in ("isolation_forest.onnx", "isolation_forest.onnx.sig"):
            shutil.copy(os.path.join(os.path.dirname(MODEL), n), d)
        with open(os.path.join(d, "isolation_forest.onnx"), "ab") as fh:
            fh.write(b"\x00")
        with self.assertRaises(RC.CacheError):
            RE.LiveIsolationForest(os.path.join(d, "isolation_forest.onnx"))

    def test_platforms_and_overlapping_or_identical_sources_are_not_paired(self):
        bh, eh = dict(self.bh), dict(self.eh)
        with self.assertRaises(RC.CacheError):
            RE._check_pair(bh, dict(eh, platform="windows"))
        with self.assertRaises(RC.CacheError):
            RE._check_pair(bh, dict(eh, events=bh["events"]))
        with self.assertRaises(RC.CacheError):
            RE._check_pair(bh, dict(eh, t0=bh["t0"], t1=bh["t1"]))

    def test_feature_activity_shows_features_with_no_source_as_zero(self):
        act = RE.feature_activity(self.bw, self.ew, self.bh["v1_names"])
        self.assertEqual(act["active_hours_deviation"]["baseline"], 0.0)       # contract: unavailable, constant 0.0
        self.assertEqual(act["session_duration_z"]["eval_attack"], 0.0)
        self.assertGreater(act["proc_spawn_rate"]["baseline"], 0.0)


if __name__ == "__main__":
    unittest.main()
