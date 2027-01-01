"""Corroboration test for pairs that are eligible AND INDEPENDENT. min of calibration-ECDFs over a one-window neighbourhood; no score is summed. Gate, not promotion."""
from __future__ import annotations

import bisect
import math

import numpy as np

from . import pairs as P
from . import stats as S
from . import vocab as V
from ..family_eval import DAY_S, incidents


def ecdf(cal_scores):
    vals = sorted(x for x in cal_scores if x is not None and not (isinstance(x, float) and math.isnan(x)))
    n = len(vals)

    def f(x):
        if x is None or (isinstance(x, float) and math.isnan(x)) or n == 0:
            return float("nan")
        return bisect.bisect_left(vals, x) / n
    return f


def neighbourhood_max(u, ws):
    """u: values aligned with windows whose starts are `ws`. Maximum of u over the window itself and its consecutive neighbours (start gap at most one window)."""
    order = sorted(range(len(ws)), key=lambda i: ws[i])
    out = [float("nan")] * len(ws)
    for p, i in enumerate(order):
        vals = [u[i]]
        for q in (p - 1, p + 1):
            if 0 <= q < len(order) and abs(ws[order[q]] - ws[i]) <= V.WINDOW_S + 1e-6:
                vals.append(u[order[q]])
        vals = [v for v in vals if not math.isnan(v)]
        out[i] = max(vals) if vals else float("nan")
    return out


def combined(a_cal, b_cal, a_other, b_other, ws_other, ws_cal):
    """Combined score for the calibration windows and for another set of windows (evaluation or fit)."""
    fa, fb = ecdf(a_cal), ecdf(b_cal)
    def comb(a, b, ws):
        ua = neighbourhood_max([fa(x) for x in a], ws)
        ub = neighbourhood_max([fb(x) for x in b], ws)
        return [float("nan") if (math.isnan(x) or math.isnan(y)) else min(x, y) for x, y in zip(ua, ub)]
    return comb(a_cal, b_cal, ws_cal), comb(a_other, b_other, ws_other)


def budget_row(cal_s, ev_s, data):
    rows = {}
    for n in V.BUDGETS:
        thr, rate = P.threshold_for_budget(cal_s, data.cal_span, n)
        if thr is None:
            rows[str(n)] = None
            continue
        fl = P.flags(ev_s, thr)
        det = P.detected_runs(fl, data)
        inc = incidents([(data.ev[i]["run_id"], data.ev[i]["ws"]) for i in data.benign if fl[i]])
        fam = {}
        for k in det:
            fam[data.run_behaviour[k]] = fam.get(data.run_behaviour[k], 0) + 1
        rows[str(n)] = {"threshold": thr, "runs_detected": len(det), "runs": len(data.runs), "incidents_per_day": (inc * DAY_S / data.ben_span) if data.ben_span else None,
                        "by_behaviour_detected": fam}
    return rows


def operating_point(rows):
    """The pre-registered 'same false-incident budget': among the alert budgets whose benign incidents/day are within the review-queue budget, the one with the most runs
    detected (ties: the smaller budget). None if no budget is within the D-C budget."""
    best = None
    for n in map(str, V.BUDGETS):
        r = rows.get(n)
        if r is None or r["incidents_per_day"] is None or r["incidents_per_day"] > V.QUEUE_BUDGET:
            continue
        if best is None or r["runs_detected"] > best[1]["runs_detected"]:
            best = (n, r)
    return best


def gate(single_name, a, b, data, cal_scores, ev_scores, B=V.RESAMPLES, seed=V.SEED):
    """Combination of scorers a and b against the strongest eligible single scorer. Pass needs ALL of: AUROC gain >= V.MIN_GAIN with the paired interval entirely above 0;
    the combination has an operating point within the D-C review-queue budget; its run recall there is not below the single scorer's recall at the single scorer's own
    D-C operating point (0 if the single scorer has none); no attack behaviour family detects fewer runs than the single scorer at those points. Page-grade status is
    reported. Failure of any criterion is a failure of the gate; nothing is relaxed."""
    ws_ev = [w["ws"] for w in data.ev]
    ws_cal = [w["ws"] for w in data.cal]
    c_cal, c_ev = combined(cal_scores[a], cal_scores[b], ev_scores[a], ev_scores[b], ws_ev, ws_cal)
    diff = S.paired_auroc_diff(c_ev, ev_scores[single_name], data.y, data.groups, B, seed)
    comb_rows = budget_row(c_cal, c_ev, data)
    sing_rows = budget_row(cal_scores[single_name], ev_scores[single_name], data)
    cp, sp = operating_point(comb_rows), operating_point(sing_rows)
    crit = {"gain_at_least": bool(diff["point"] is not None and diff["point"] >= V.MIN_GAIN),
            "gain_interval_above_zero": bool(diff["ci"] is not None and diff["ci"][0] > 0),
            "combination_has_operating_point_within_queue_budget": cp is not None}
    single_recall = sp[1]["runs_detected"] if sp else 0
    crit["recall_not_below_single"] = bool(cp is not None and cp[1]["runs_detected"] >= single_recall)
    fam_ok = True
    if cp is not None and sp is not None:
        for fam, k in sp[1]["by_behaviour_detected"].items():
            fam_ok &= cp[1]["by_behaviour_detected"].get(fam, 0) >= k
    crit["no_family_regression"] = bool(cp is not None and fam_ok)
    return {"pair": [a, b], "single": single_name, "auroc_diff": diff, "combined_budgets": comb_rows, "single_budgets": sing_rows,
            "combined_operating_point": None if cp is None else {"budget": cp[0], **cp[1]}, "single_operating_point": None if sp is None else {"budget": sp[0], **sp[1]},
            "page_grade_within_budget": bool(cp is not None and cp[1]["incidents_per_day"] <= V.PAGE_BUDGET),
            "criteria": crit, "passes": all(crit.values()),
            "note": "dev windows: benign incidents/day are extrapolated from heavy back-to-back workloads and overstate a real day; a pass is a gate to further study, not a promotion"}
