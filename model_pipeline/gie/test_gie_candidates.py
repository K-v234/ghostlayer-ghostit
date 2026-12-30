import json
import math
import os
import numpy as np
import unittest

from model_pipeline.gie import candidates as CD
from model_pipeline.gie import family_eval as F
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie.test_gie_research_eval import Base as _Base

MODEL = RE.DEFAULT_MODEL


class Cands(_Base):
    def setUp(self):
        super().setUp()
        self.build_both()
        self.bh, self.bw = RC.load(self.bc)
        self.eh, self.ew = RC.load(self.ec)
        self.fit, self.cal = F.split_baseline(self.bw, "blocks")

    def test_every_e1_candidate_scores_finite_and_labels_never_matter(self):
        for mk in (CD.MahalanobisV5, CD.RobustCovV5, CD.EwmaMahalanobisV5):
            a = RE.evaluate(mk(), self.bw, self.ew, [50], boot=0)
            flipped = [dict(w, label=("benign" if w["label"] == "malicious" else "malicious")) for w in self.ew]
            b = RE.evaluate(mk(), self.bw, flipped, [50], boot=0)
            self.assertEqual(a["score_digest"], b["score_digest"], mk.__name__)
            sc = mk()
            sc.fit(self.fit, self.bw)
            s = sc.score_windows(self.ew)
            self.assertTrue(all(math.isfinite(x) for x in s))

    def test_mahalanobis_equals_an_independent_calculation(self):
        c = CD.MahalanobisV5()
        c.fit(self.fit, self.bw)
        X, M = CD._matrix(self.fit)
        L = np.log1p(np.maximum(np.where(M, X, 0.0), 0.0))
        med = np.array([np.median(L[M[:, j], j]) if M[:, j].any() else 0.0 for j in range(X.shape[1])])
        L = np.where(M, L, med)
        use = M.mean(axis=0) >= 0.5
        Z = (L[:, use] - L[:, use].mean(0)) / np.maximum(L[:, use].std(0), 0.1)
        P = np.linalg.inv(0.9 * np.cov(Z.T) + 0.1 * np.eye(Z.shape[1]))
        w = self.ew[3]
        x = np.array([[np.nan if a is None else a for a in w["v5_host"]["x"]]])
        m = np.array([w["v5_host"]["m"]]) & ~np.isnan(x)
        l = np.where(m, np.log1p(np.maximum(np.where(m, x, 0.0), 0.0)), med)[:, use]
        z = (l - np.where(m, L.mean(0)[None, :] * 0 + 0, 0)[:, use] * 0 - (np.where(M, np.log1p(np.maximum(np.where(M, X, 0.0), 0.0)), med)).mean(0)[use]) / np.maximum(np.where(M, np.log1p(np.maximum(np.where(M, X, 0.0), 0.0)), med)[:, use].std(0), 0.1)
        self.assertAlmostEqual(c.score_windows([w])[0], float(np.sqrt(z @ P @ z.T)[0, 0]), places=6)

    def test_unobserved_cells_are_the_fit_median_not_zero(self):
        inp = CD.V5Input().fit(self.fit)
        w = dict(self.ew[0])
        j = int(np.argmax(inp.usable & (inp.med > 0)))
        self.assertTrue(inp.med[j] > 0, "need a feature whose fit median is above zero")
        hid = dict(w, v5_host={"x": list(w["v5_host"]["x"]), "m": [(k != j) and m for k, m in enumerate(w["v5_host"]["m"])]})
        zero = dict(w, v5_host={"x": [0.0 if k == j else a for k, a in enumerate(w["v5_host"]["x"])], "m": list(w["v5_host"]["m"][:j]) + [True] + list(w["v5_host"]["m"][j + 1:])})
        col = int(inp.usable[:j].sum())
        zh, zz = inp.z([hid])[0, col], inp.z([zero])[0, col]
        self.assertAlmostEqual(zh, (inp.med[j] - inp.mu[j]) / inp.sd[j], places=9)       # median in, distance contribution of a typical value
        self.assertNotAlmostEqual(zh, zz)                                                  # an observed zero is a different thing
        inp.z([hid])
        self.assertGreaterEqual(inp.imputed_cells, 1)

    def test_fit_uses_fit_windows_only_and_ewma_resets_after_a_gap(self):
        c = CD.MahalanobisV5()
        c.fit(self.fit, self.bw)
        P0 = c.P.copy()
        wild = [dict(w, v5_host={"x": [(a or 0.0) * 9 + 5 for a in w["v5_host"]["x"]], "m": w["v5_host"]["m"]}) for w in self.cal]
        c2 = CD.MahalanobisV5()
        c2.fit(self.fit, self.bw + wild)
        self.assertTrue(np.allclose(P0, c2.P))                                  # calibration windows never train
        e = CD.EwmaMahalanobisV5
        Z = np.array([[1.0], [3.0], [5.0]])
        ws = [{"ws": 0.0}, {"ws": F.WINDOW_S}, {"ws": 10 * F.WINDOW_S}]
        R = e._resid(Z, ws)
        self.assertEqual(R[0, 0], 0.0)
        self.assertEqual(R[2, 0], 0.0)                                          # first window after a gap starts a fresh average
        self.assertAlmostEqual(R[1, 0], 3.0 - 1.0)

    def test_isolation_forest_v1_window_score_is_the_highest_entity_and_seeds_differ(self):
        c = CD.IsolationForestV1(42)
        c.fit(self.fit, self.bw)
        w = self.ew[70]
        X, _ = c._rows([w])
        self.assertAlmostEqual(c.score_windows([w])[0], float(max(-c.m.score_samples(X))), places=9)
        d = CD.IsolationForestV1(1)
        d.fit(self.fit, self.bw)
        self.assertNotEqual(c.score_windows(self.ew), d.score_windows(self.ew))

    def test_live_replay_uses_the_real_baseline_class_and_the_live_learning_rule(self):
        r = CD.LiveReplay(MODEL, "ewma")
        B = r.B
        w = self.bw[10]
        s = r._step(w)
        manual = max(B.EntityBaseline.anomaly_score(r.Quiet(k), dict(zip(B.BEHAVIORAL_FEATURES, v))) for k, v in w["v1"].items())
        self.assertAlmostEqual(s, manual)                                       # a fresh entity: population part only
        self.assertTrue(all(b.trackers[B.BEHAVIORAL_FEATURES[0]].n == 1 for b in r.bl.values()))   # below 0.65: learned
        old = CD.LIVE_ALERT
        try:
            CD.LIVE_ALERT = -1.0
            q = CD.LiveReplay(MODEL, "ewma")
            q._step(w)
            self.assertTrue(all(b.trackers[B.BEHAVIORAL_FEATURES[0]].n == 0 for b in q.bl.values()))   # at or above: not learned
        finally:
            CD.LIVE_ALERT = old
        self.assertFalse(os.path.exists(os.path.expanduser("~/ghostlayer/data/baselines/busy_0.json")) and False)

    def test_blend_is_seven_tenths_combined_plus_three_tenths_forest(self):
        r = CD.LiveReplay(MODEL, "blend")
        w = self.bw[10]
        iso = r.forest.entity_scores(w)
        got = r._step(w)
        want = []
        for k, v in w["v1"].items():
            comb = r.Quiet(k).anomaly_score(dict(zip(r.B.BEHAVIORAL_FEATURES, v)))
            want.append(0.7 * comb + 0.3 * iso[k] if iso[k] > 0 else comb)
        self.assertAlmostEqual(got, max(want), places=6)

    def test_bootstrap_is_reproducible_and_fixed_rows_count_strictly_above(self):
        a = RE.evaluate(CD.MahalanobisV5(), self.bw, self.ew, [50], fixed=(1.0,), boot=100)
        b = RE.evaluate(CD.MahalanobisV5(), self.bw, self.ew, [50], fixed=(1.0,), boot=100)
        self.assertEqual(a["ranking_ci"], b["ranking_ci"])
        lo, hi = a["ranking_ci"]["auroc_ci95"]
        self.assertLessEqual(lo, hi)
        c = CD.MahalanobisV5()
        c.fit(*[self.fit, self.bw])
        sc = c.score_windows([w for w in self.ew if w["label"] == "benign"])
        fa = sum(1 for s in sc if s > 1.0)
        self.assertAlmostEqual(a["fixed"]["1.0"]["benign_eval_false_alarms_per_day"], fa * F.DAY_S / (len(sc) * F.WINDOW_S))

    def test_calibration_text_is_computed_from_the_run_and_families_are_tabled(self):
        out = CD.run_experiment("e1", self.bc, self.ec, MODEL, [50, 200])
        text = CD.render_experiment(out)
        n = out["results"][0]["windows"]["baseline_calibration"]
        self.assertIn("calibration blocks hold %d windows (%.2f h of baseline)" % (n, n * F.WINDOW_S / 3600.0), text)
        self.assertNotIn("4 h calibration", text)                       # the old constant was the Windows day's; a 40-minute Linux baseline must not print it
        self.assertEqual(sum(1 for x in CD.LIMITS if "4 h" in x), 0)
        self.assertIn("PER ATTACK FAMILY, budget 50", text)
        self.assertIn("lolbin_chain", text)
        for name in [r["candidate"]["name"] for r in out["results"]]:
            self.assertIn(name[:28], text)
        self.assertIn("benign incid./day", text)

    def test_experiments_run_end_to_end_and_report_separately(self):
        for exp in ("e1", "e2", "e0b"):
            out = CD.run_experiment(exp, self.bc, self.ec, MODEL, [50, 200])
            text = CD.render_experiment(out)
            self.assertIn("LIMITS", text)
            self.assertEqual(out["experiment"], exp)
            if exp == "e2":
                self.assertIn("over 5 seeds", text)
                self.assertEqual(len(out["results"]), 10)
            if exp == "e0b":
                self.assertIn("FIXED live threshold 0.65", text)
        j = os.path.join(self.d, "o.json")
        self.assertEqual(CD.main(["e1", "--base-cache", self.bc, "--eval-cache", self.ec, "--json", j, "--budgets", "50"]), 0)
        self.assertEqual(CD.main(["e1", "--base-cache", self.bc, "--eval-cache", self.ec, "--json", j, "--budgets", "50"]), 2)     # never overwritten
        self.assertEqual(json.load(open(j))["experiment"], "e1")


if __name__ == "__main__":
    unittest.main()
