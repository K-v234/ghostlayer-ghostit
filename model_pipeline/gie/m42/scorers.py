"""Scores from the EXISTING scorer classes under the SAME protocol as research_eval.evaluate (fit on the fit blocks, then score calibration, fit and evaluation windows in that
order). The score digest is computed exactly as evaluate computes it, so a published digest can be compared. Nothing is reconstructed; a scorer that cannot run is
reported as NOT RUN with the reason."""
from __future__ import annotations

import hashlib
import json
import math

from .. import family_eval as F
from . import vocab as V


def score_digest(cal_s, fit_s, ev_s):
    return hashlib.sha256(json.dumps([None if (isinstance(x, float) and math.isnan(x)) else round(x, 9) for x in list(cal_s) + list(fit_s) + list(ev_s)]).encode()).hexdigest()[:16]


def run_protocol(cand, base, ev, split=V.SPLIT):
    fit, cal = F.split_baseline(base, mode=split)
    if hasattr(cand, "fit"):
        cand.fit(fit, base)
    cal_s, fit_s, ev_s = cand.score_windows(cal), cand.score_windows(fit), cand.score_windows(ev)
    cal_s, fit_s, ev_s = [float(x) for x in cal_s], [float(x) for x in fit_s], [float(x) for x in ev_s]
    return {"name": cand.name, "describe": cand.describe(), "cal": cal_s, "fit": fit_s, "ev": ev_s, "digest": score_digest(cal_s, fit_s, ev_s)}, fit, cal


def default_factories(model_path):
    """-> list of (label, zero-argument constructor). Imports happen inside the constructors so a missing optional dependency only affects that scorer."""
    def mk(cls_name, *a):
        def f():
            from .. import candidates as C
            return getattr(C, cls_name)(*a)
        return f

    def live(mode):
        def f():
            from .. import candidates as C
            return C.LiveReplay(model_path, mode)
        return f

    def snn(v, s):
        def f():
            from .. import snn_controls as SC
            return SC.SnnVariant(v, s)
        return f

    def snnb(kind):
        def f():
            from .. import snn_controls as SC
            return SC.SnnBaseline(kind)
        return f
    return [("e1_mahalanobis_v5", mk("MahalanobisV5")), ("e1_robust_cov_v5", mk("RobustCovV5")), ("e1_ewma_mahalanobis_v5", mk("EwmaMahalanobisV5")),
            ("e2_forest_v5_s%d" % V.FOREST_SEED, mk("IsolationForestV5", V.FOREST_SEED)), ("e2_forest_v1_s%d" % V.FOREST_SEED, mk("IsolationForestV1", V.FOREST_SEED)),
            ("e0b_live_ewma", live("ewma")), ("e0b_live_blend", live("blend")),
            ("e3_snn_s%d" % V.SNN_SEED, snn("snn", V.SNN_SEED)), ("e3_mahalanobis", snnb("mahalanobis")), ("e3_ewma_mahalanobis", snnb("ewma_mahalanobis"))]


EXCLUDED = [{"name": "flow", "reason": "no verified per-window score vector with matching provenance and digest (owner decision D-4); scores are never reconstructed"},
            {"name": "novelty", "reason": "no verified per-window score vector with matching provenance and digest (owner decision D-4); scores are never reconstructed"}]


def sensitivity_factories():
    """Seed-sensitivity only (AUROC and eligibility per seed; no extra pairs)."""
    def forest(kind, s):
        def f():
            from .. import candidates as C
            return getattr(C, "IsolationForestV5" if kind == 5 else "IsolationForestV1")(s)
        return f

    def snn(s):
        def f():
            from .. import snn_controls as SC
            return SC.SnnVariant("snn", s)
        return f
    out = []
    for s in (1, 2, 3, 4):
        out += [("e2_forest_v5_s%d" % s, forest(5, s)), ("e2_forest_v1_s%d" % s, forest(1, s))]
    for s in V.SNN_SEEDS_SENSITIVITY:
        if s != V.SNN_SEED:
            out.append(("e3_snn_s%d" % s, snn(s)))
    return out
