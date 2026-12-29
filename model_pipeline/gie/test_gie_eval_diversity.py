"""Windows evaluation diversity: catalogue, independence of training and evaluation, dev/test split, interpreter / precision / latency reporting,
regression comparison, resource report, and that run labels never reach a score. Synthetic fixtures: not a measurement."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import numpy as np

from model_pipeline.gie import capture as C
from model_pipeline.gie import family_eval as F
from model_pipeline.gie.test_gie_family_eval import write
from model_pipeline.gie.test_gie_windows_files import events, HOST, ROOT, T0


def capture_marks(scn_attack, scn_benign, E0, run_id="r1", operator="x", platform="windows"):
    m = lambda kind, t, **kw: dict({"kind": kind, "host": HOST, "platform": platform, "t": t, "operator": operator}, **kw)
    return [m("run_start", E0 + 0.5, scenario_id=scn_benign, run_id="b#" + run_id, pid=ROOT), m("run_end", E0 + 40 * 15 - 0.5, scenario_id=scn_benign, run_id="b#" + run_id),
            m("run_start", E0 + 60 * 15 + 0.5, scenario_id=scn_attack, run_id="a#" + run_id, pid=ROOT), m("run_end", E0 + 70 * 15 - 0.5, scenario_id=scn_attack, run_id="a#" + run_id)]


class Catalogue(unittest.TestCase):
    def setUp(self):
        self.cat = F.catalogue()
        self.ext = json.load(open(F.EXT_CATALOGUE))["scenarios"]

    def test_merge_is_clean_and_ids_unique(self):
        ids = [s["id"] for s in self.cat["scenarios"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), len(F.L.catalogue()["scenarios"]) + len(self.ext))

    def test_every_extension_scenario_declares_interpreter_and_split(self):
        for s in self.ext:
            self.assertIn(s["interpreter"], ("cmd", "wsh", "python", "powershell"), s["id"])
            self.assertIn(s["split"], ("dev", "test"), s["id"])
            self.assertEqual(s["platforms"], ["windows"])
            if s["label"] == "malicious":
                self.assertIn(s["behaviour"], ("bulk_file_modify", "beacon", "beacon_slow", "lolbin_chain", "shadow_copy_delete"))

    def test_every_attack_behaviour_runs_in_every_interpreter_in_dev_and_test(self):
        have = {(s["behaviour"], s["interpreter"], s["split"]) for s in self.ext if s["label"] == "malicious"}
        for beh in ("bulk_file_modify", "beacon", "beacon_slow", "lolbin_chain", "shadow_copy_delete"):
            for interp in ("cmd", "wsh", "python"):
                for split in ("dev", "test"):
                    self.assertIn((beh, interp, split), have)
            self.assertIn((beh, "powershell", "test"), have)        # PowerShell dev variants are the five scenarios of scenarios_v1.json

    def test_benign_workloads_cover_the_requested_kinds_and_name_their_lookalikes(self):
        ben = [s for s in self.ext if s["label"] == "benign"]
        self.assertGreaterEqual(len({s["id"] for s in ben if s["split"] == "dev"}), 10)
        self.assertTrue(all(s.get("lookalike_of") for s in ben))
        for kind in ("ps_diagnostics", "archive_tar", "backup_restore", "update_swap", "file_sync", "dev_build_cmd", "web_curl", "health_poll_cmd", "health_poll_python", "health_poll_powershell"):
            self.assertIn("benign_" + kind, {s["id"] for s in ben})

    def test_meta_defaults(self):
        self.assertEqual(F.meta("sim_beacon", "windows"), ("powershell", "beacon", "dev"))
        self.assertEqual(F.meta("sim_beacon", "linux"), ("native", "beacon", "dev"))
        self.assertEqual(F.meta("sim_beacon_cmd_t", "windows"), ("cmd", "beacon", "test"))
        self.assertEqual(F.meta("baseline_clean")[2], "all")


class Independence(unittest.TestCase):
    def per(self, a, b, label="benign"):
        return [{"start": a, "end": b, "run_id": "x%d" % a, "label": label}]

    def test_disjoint_is_accepted(self):
        F.check_independent(self.per(0, 100), self.per(1000, 1100))

    def test_overlap_and_touching_are_refused(self):
        with self.assertRaises(C.CaptureError):
            F.check_independent(self.per(0, 100), self.per(50, 150))
        with self.assertRaises(C.CaptureError):
            F.check_independent(self.per(0, 100), self.per(110, 150))          # inside the 30 s guard

    def test_same_file_is_refused(self):
        with self.assertRaises(C.CaptureError):
            F.check_independent([], [], "/tmp/a.jsonl", "/tmp/../tmp/a.jsonl")

    def test_blocks_split_interleaves_and_halves_is_unchanged(self):
        bk = list(range(400))
        fit, cal = F.split_baseline(bk, "blocks", 80)
        self.assertEqual(fit[:80], bk[:80])
        self.assertEqual(cal[:80], bk[80:160])
        self.assertEqual(len(fit) + len(cal), 400)
        self.assertEqual(F.split_baseline(bk), (bk[:200], bk[200:]))
        with self.assertRaises(C.CaptureError):
            F.split_baseline(list(range(50)), "blocks", 80)

    def test_keep_splits(self):
        mk = lambda sid: (None, {"scenario_id": sid, "platform": "windows"})
        items = [mk("sim_beacon_cmd"), mk("sim_beacon_cmd_t"), mk("baseline_clean")]
        self.assertEqual([p["scenario_id"] for _, p in F.keep_splits(items, "dev")], ["sim_beacon_cmd", "baseline_clean"])
        self.assertEqual([p["scenario_id"] for _, p in F.keep_splits(items, "test")], ["sim_beacon_cmd_t", "baseline_clean"])
        self.assertEqual(len(F.keep_splits(items, "all")), 3)


class EndToEnd(unittest.TestCase):
    def build(self, scn_attack="sim_bulk_file_modify_cmd", scn_benign="benign_archive_tar", **kw):
        d = tempfile.mkdtemp()
        tr, trc, ev, evc = (os.path.join(d, x) for x in ("tr", "trc", "ev", "evc"))
        write(tr, events(np.random.default_rng(1), T0, 160))
        write(trc, [{"kind": "baseline_start", "host": HOST, "platform": "windows", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "windows", "t": T0 + 160 * 15 + 1}])
        E0 = T0 + 100000
        write(ev, events(np.random.default_rng(2), E0, 100, attack_buckets=(62, 64, 66), tag=1))
        write(evc, capture_marks(scn_attack, scn_benign, E0, **kw))
        return d, tr, trc, ev, evc

    def evaluate(self, **kw):
        d, tr, trc, ev, evc = self.build(**kw)
        st = F.train(tr, trc, HOST, "windows")
        return F.evaluate(st, ev, evc, HOST, [50], "windows")

    def test_report_has_interpreter_precision_latency_and_threshold(self):
        r = self.evaluate()["budgets"]["50"]["host"]
        self.assertEqual(r["attack_by_interpreter"], {"cmd": "1/1"})
        self.assertIn("bulk_file_modify/cmd", r["attack_by_behaviour_interpreter"])
        self.assertEqual(r["run_recall"], 1.0)
        self.assertGreater(r["window_precision"], 0.0)
        self.assertGreater(r["window_recall"], 0.0)
        self.assertGreater(r["threshold"], 0)
        self.assertIn("cmd", r["benign_false_alarms_per_day_by_interpreter"])
        lat = r["latency_s"]
        self.assertGreaterEqual(lat["median"], 15.0)               # a flag comes at the END of a 15 s window
        self.assertLessEqual(lat["max"], 150.0)
        self.assertEqual(lat["resolution_s"], 15.0)

    def test_labels_and_runner_metadata_never_reach_a_score(self):
        a = self.evaluate(scn_attack="sim_bulk_file_modify_cmd", scn_benign="benign_archive_tar", run_id="r1", operator="alice")
        b = self.evaluate(scn_attack="sim_beacon_python_t", scn_benign="benign_web_curl", run_id="zzz", operator="bob")
        self.assertEqual(a["score_digest"], b["score_digest"])     # same events, different scenario names, run ids and operators: identical scores

    def test_scoring_cost_is_reported(self):
        self.assertGreater(self.evaluate()["scoring_ms_per_window"]["max"], 0)

    def test_main_refuses_overlapping_captures(self):
        d, tr, trc, ev, evc = self.build()
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as cm, redirect_stdout(buf):
            F.main(["--host", HOST, "--platform", "windows", "--train-events", tr, "--train-capture", trc, "--eval-events", ev, "--eval-capture", trc])
        self.assertIn("refused", str(cm.exception))

    def test_main_runs_dev_split_and_hides_test_scenarios(self):
        d, tr, trc, ev, evc = self.build(scn_attack="sim_beacon_python_t")
        with self.assertRaises(SystemExit) as cm, redirect_stdout(io.StringIO()):
            F.main(["--host", HOST, "--platform", "windows", "--train-events", tr, "--train-capture", trc, "--eval-events", ev, "--eval-capture", evc, "--budgets", "50"])
        self.assertIn("no attack windows in split 'dev'", str(cm.exception))

    def test_main_full_run_writes_provenance_resources_and_compare(self):
        d, tr, trc, ev, evc = self.build(scn_attack="sim_bulk_file_modify_cmd", scn_benign="benign_archive_tar")
        out1, out2 = os.path.join(d, "r1.json"), os.path.join(d, "r2.json")
        base = ["--host", HOST, "--platform", "windows", "--train-events", tr, "--train-capture", trc, "--eval-events", ev, "--eval-capture", evc, "--budgets", "50", "--baseline-split", "blocks"]
        with redirect_stdout(io.StringIO()):
            F.main(base + ["--json", out1])
        res = json.load(open(out1))
        self.assertEqual(res["provenance"]["splits"], "dev")
        self.assertEqual(res["provenance"]["evaluated_scenarios"], ["benign_archive_tar", "sim_bulk_file_modify_cmd"])
        E0 = T0 + 100000
        rs = os.path.join(d, "res.jsonl")
        write(rs, [{"t": E0 + 10, "cpu_pct": 2.0, "ws_mb": 80.0}, {"t": E0 + 20, "cpu_pct": 4.0, "ws_mb": 90.0}, {"t": E0 + 60 * 15 + 10, "cpu_pct": None, "ws_mb": 85.0}])
        buf = io.StringIO()
        with redirect_stdout(buf):
            F.main(base + ["--json", out2, "--resources", rs, "--compare", out1])
        text = buf.getvalue()
        self.assertIn("PROVENANCE", text)
        self.assertIn("AGENT RESOURCES", text)
        self.assertIn("no regression found", text)
        self.assertIn("detection latency", text)


class Compare(unittest.TestCase):
    def res(self, fa, det, lowo_fa=None, lowo_det=None):
        r = {"budgets": {"50": {"host": {"benign_false_alarms_per_day": fa, "by_scenario": {k: "%d/4" % v for k, v in det.items()}}}}}
        if lowo_fa is not None:
            r["lowo"] = {"budgets": {"50": {"host": {"false_alarms_per_day": lowo_fa, "attack_run_share_by_scenario": lowo_det}}}}
        return r

    def test_regression_is_named(self):
        out = F.compare(self.res(100, {"sim_a": 4, "sim_b": 4}), self.res(100, {"sim_a": 4, "sim_b": 2}))
        self.assertTrue(any(x.startswith("REGRESSION") and "sim_b" in x for x in out))

    def test_fewer_false_alarms_with_recall_collapse_is_not_an_improvement(self):
        out = F.compare(self.res(600, {"sim_a": 4, "sim_b": 4, "sim_c": 4}), self.res(0, {"sim_a": 4, "sim_b": 0, "sim_c": 0}))
        self.assertTrue(any(x.startswith("NOT AN IMPROVEMENT") for x in out))

    def test_fewer_false_alarms_with_same_recall_is_clean(self):
        self.assertEqual(F.compare(self.res(600, {"sim_a": 4}), self.res(10, {"sim_a": 4})), ["no regression found in the 1 shared views"])

    def test_only_shared_scenarios_are_compared(self):
        out = F.compare(self.res(100, {"sim_a": 4}), self.res(100, {"sim_a": 4, "sim_new": 0}))
        self.assertTrue(out[0].startswith("no regression"))

    def test_more_false_alarms_is_flagged_and_lowo_views_are_compared(self):
        out = F.compare(self.res(100, {"sim_a": 4}, 50, {"sim_a": 1.0}), self.res(400, {"sim_a": 4}, 50, {"sim_a": 0.5}))
        self.assertTrue(any(x.startswith("MORE FALSE ALARMS") for x in out))
        self.assertTrue(any(x.startswith("REGRESSION") and "leave-one-workload-out" in x for x in out))


class Resources(unittest.TestCase):
    def test_report_groups_by_period_and_keeps_unmeasured_as_none(self):
        d = tempfile.mkdtemp()
        f = os.path.join(d, "r.jsonl")
        write(f, [{"t": 5, "cpu_pct": 1.0, "ws_mb": 50.0}, {"t": 15, "cpu_pct": 3.0, "ws_mb": 70.0}, {"t": 25, "cpu_pct": None, "ws_mb": 60.0}, {"t": 99, "cpu_pct": 9.0, "ws_mb": 1.0}])
        per = [{"start": 0, "end": 20, "kind": "baseline", "scenario_id": "baseline_clean"}, {"start": 21, "end": 30, "kind": "run", "scenario_id": "sim_beacon_cmd"}]
        r = F.resource_report(f, per)
        self.assertEqual(r["baseline"]["cpu_pct_max"], 3.0)
        self.assertEqual(r["baseline"]["samples"], 2)
        self.assertIsNone(r["sim_beacon_cmd"]["cpu_pct_median"])
        self.assertEqual(r["sim_beacon_cmd"]["ws_mb_max"], 60.0)


if __name__ == "__main__":
    unittest.main()
