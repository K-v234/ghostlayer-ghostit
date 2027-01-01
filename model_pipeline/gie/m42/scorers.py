"""Scores from the EXISTING scorer classes under the SAME protocol as research_eval.evaluate (fit on the fit blocks, then score calibration, fit and evaluation windows in that
order). The score digest is computed exactly as evaluate computes it, so a published digest can be compared. Nothing is reconstructed; a scorer that cannot run is
reported as NOT RUN with the reason."""
from __future__ import annotations

import hashlib
import json
import math

import numpy as np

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


def _mk(module, cls_name, *a):
    def f():
        import importlib
        mod = importlib.import_module("model_pipeline.gie." + module)
        return getattr(mod, cls_name)(*a)
    return f


def default_factories(model_path):
    """Scorers without a seed: list of (label, zero-argument constructor). Labels are the scorers' own recorded names (the E0b/E1/E3 reports), so digests can be compared directly."""
    return [("e1_mahalanobis_v5", _mk("candidates", "MahalanobisV5")), ("e1_robust_covariance_v5", _mk("candidates", "RobustCovV5")),
            ("e1_ewma_mahalanobis_v5", _mk("candidates", "EwmaMahalanobisV5")),
            ("e0b_live_replay_blend", _mk("candidates", "LiveReplay", model_path, "blend")), ("e0b_live_replay_ewma", _mk("candidates", "LiveReplay", model_path, "ewma")),
            ("e3_mahalanobis", _mk("snn_controls", "SnnBaseline", "mahalanobis")), ("e3_ewma_mahalanobis", _mk("snn_controls", "SnnBaseline", "ewma_mahalanobis"))]


def default_seed_families():
    """Seeded scorers: list of (family label, [(seed, member label, constructor)]). ALL seeds of the recorded runs; the member labels are the recorded candidate names.
    'SNN control' is read as the E3 SNN (variant snn); its temporal-memory ablations (zero_rec, reset_each, shuffled) are not entered: they test memory, not detection, and would add
    three near-copies of one model to the pair count."""
    return [("e2_isolation_forest_v5", [(s, "e2_isolation_forest_v5_seed%d" % s, _mk("candidates", "IsolationForestV5", s)) for s in V.FOREST_SEEDS]),
            ("e2_isolation_forest_v1", [(s, "e2_isolation_forest_v1_seed%d" % s, _mk("candidates", "IsolationForestV1", s)) for s in V.FOREST_SEEDS]),
            ("e3_snn", [(s, "e3_snn_seed%d" % s, _mk("snn_controls", "SnnVariant", "snn", s)) for s in V.SNN_SEEDS])]


def ensemble_label(family, n):
    return "%s_mean_of_%d_seeds" % (family, n)


def mean_scores(members):
    """members: list of run_protocol results (same windows) -> one result whose cal/fit/ev lists are the per-window means (NaN if any member is NaN)."""
    out = {}
    for k in ("cal", "fit", "ev"):
        arr = np.array([m[k] for m in members], dtype=float)
        out[k] = [float(x) for x in arr.mean(axis=0)]
    out["digest"] = score_digest(out["cal"], out["fit"], out["ev"])
    out["describe"] = {"ensemble_of": [m["name"] for m in members], "rule": V.DEFINITIONS["seed_ensemble"]}
    return out


EXCLUDED = [{"name": "flow", "reason": "no verified per-window score vector with matching provenance and digest (owner decision D-4); scores are never reconstructed"},
            {"name": "novelty", "reason": "no verified per-window score vector with matching provenance and digest (owner decision D-4); scores are never reconstructed"}]
