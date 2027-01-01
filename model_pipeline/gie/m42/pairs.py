"""Eligibility, duplicate check and pairwise independence of scorers on the SAME evaluation windows. Inputs are plain score vectors; nothing is reconstructed."""
from __future__ import annotations

import math

import numpy as np

from . import stats as S
from . import vocab as V
from ..family_eval import DAY_S, threshold_for_budget


class Data:
    """One platform's evaluation windows: labels, block keys and attack-run keys, all read from the cache AFTER scoring (never a score input)."""

    def __init__(self, ev_windows, cal_windows, fit_windows):
        self.ev, self.cal, self.fit = ev_windows, cal_windows, fit_windows
        self.y = np.array([1 if w["label"] == "malicious" else 0 for w in ev_windows], dtype=int)
        self.groups = [(w["run_id"], w["p_start"]) for w in ev_windows]
        self.run_key = [(w["run_id"], w["scenario_id"]) for w in ev_windows]
        self.cal_span = len(cal_windows) * V.WINDOW_S
        self.benign = np.flatnonzero(self.y == 0)
        self.attack = np.flatnonzero(self.y == 1)
        self.runs = sorted({self.run_key[i] for i in self.attack}, key=str)
        self.run_behaviour = {self.run_key[i]: ev_windows[i]["behaviour"] for i in self.attack}
        self.ben_span = len(self.benign) * V.WINDOW_S


def eligibility(scores, data, B=V.RESAMPLES, seed=V.SEED):
    """scores: name -> eval score list. Eligible only if the run-bootstrap AUROC lower bound is above V.AUROC_ELIGIBLE_LOWER and the separation is not perfect
    (AUROC at least V.SUSPICIOUS_AUROC is treated as suspected label leakage: reported, excluded, never used in a pair)."""
    out = {}
    for n, s in scores.items():
        r = S.boot_auroc(s, data.y, data.groups, B, seed)
        lo = r["ci"][0] if r["ci"] else None
        sus = bool(r["auroc"] is not None and r["auroc"] >= V.SUSPICIOUS_AUROC)
        ok = bool(lo is not None and lo > V.AUROC_ELIGIBLE_LOWER and not sus)
        if sus:
            why = "perfect separation (AUROC %.3f): suspected label leakage, excluded and to be investigated" % r["auroc"]
        elif ok:
            why = "lower bound %.3f > %.1f" % (lo, V.AUROC_ELIGIBLE_LOWER)
        elif r["auroc"] is None:
            why = "AUROC not computable"
        elif lo is None:
            why = "interval undefined"
        else:
            why = "lower bound %.3f not above %.1f" % (lo, V.AUROC_ELIGIBLE_LOWER)
        out[n] = {"auroc": r["auroc"], "ci95": r["ci"], "suspicious_perfect_separation": sus, "eligible": ok, "reason": why}
    return out


def duplicates(scores, order):
    """Earlier scorer in `order` is kept; a later one that is an exact constant multiple of it is a duplicate."""
    dup = {}
    for j, b in enumerate(order):
        for a in order[:j]:
            if a in dup:
                continue
            c = S.exact_multiple(scores[a], scores[b])
            if c is not None:
                dup[b] = {"of": a, "constant": c}
                break
    return dup


def thresholds(cal_scores, data, budgets=V.BUDGETS):
    out = {}
    for n in budgets:
        thr, rate = threshold_for_budget(cal_scores, data.cal_span, n)
        out[n] = {"threshold": thr, "calibration_alerts_per_day": rate}
    return out


def flags(ev_scores, thr):
    s = np.asarray(ev_scores, dtype=float)
    if thr is None:
        return np.zeros(len(s), dtype=bool)
    return np.isfinite(s) & (s > thr)


def detected_runs(fl, data):
    return sorted({data.run_key[i] for i in data.attack if fl[i]}, key=str)


def pair_analysis(a, b, data, cal_scores, ev_scores, B=V.RESAMPLES, seed=V.SEED):
    """One pair. rho and co-alerts on BENIGN windows only. Attack-side agreement is descriptive."""
    ben = data.benign
    groups = [data.groups[i] for i in ben]
    ea, eb = np.asarray(ev_scores[a], dtype=float), np.asarray(ev_scores[b], dtype=float)
    rho = S.boot_abs_spearman(ea[ben], eb[ben], groups, B, seed)
    ta, tb = thresholds(cal_scores[a], data), thresholds(cal_scores[b], data)
    per, attack = {}, {}
    for n in V.BUDGETS:
        fa, fb = flags(ea, ta[n]["threshold"]), flags(eb, tb[n]["threshold"])
        co = S.boot_coalert(fa[ben], fb[ben], groups, B, seed)
        per[str(n)] = (co, S.label_budget(rho, co))
        ra, rb = detected_runs(fa, data), detected_runs(fb, data)
        attack[str(n)] = {"runs": len(data.runs), "detected_a": len(ra), "detected_b": len(rb), "both": len(set(ra) & set(rb)), "either": len(set(ra) | set(rb)),
                          "jaccard": S.jaccard(ra, rb)}
    label = S.label_pair(rho, per)
    fam = {}
    for sc in sorted({data.ev[i]["scenario_id"] for i in ben}):
        idx = [i for i in ben if data.ev[i]["scenario_id"] == sc]
        fam[sc] = {"n": len(idx), "rho": S.spearman(ea[idx], eb[idx])}
    return {"a": a, "b": b, "label": label, "rho": rho, "benign_windows": int(len(ben)),
            "co_alert": {n: {"label": l, **c} for n, (c, l) in per.items()}, "attack_agreement": attack,
            "benign_by_workload_descriptive": fam, "note": "per-workload rho is descriptive: too few blocks for an interval and no label"}


def all_pairs(names, data, cal_scores, ev_scores, B=V.RESAMPLES, seed=V.SEED):
    res = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            res.append(pair_analysis(a, b, data, cal_scores, ev_scores, B, seed))
    return res
