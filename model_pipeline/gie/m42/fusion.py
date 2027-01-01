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


def neighbourhood_max(u, ws, runs=None):
    """u: values aligned with windows whose starts are `ws` and whose runs are `runs` (None: all windows are one run). Maximum of u over the window itself and its
    consecutive neighbours (start gap at most one window) IN THE SAME RUN: a window of another run never contributes, however close its timestamp."""
    runs = [None] * len(ws) if runs is None else [str(r) for r in runs]
    if len(runs) != len(ws) or len(u) != len(ws):
        raise ValueError("values, starts and runs must have the same length")
    order = sorted(range(len(ws)), key=lambda i: (runs[i], ws[i]))
    out = [float("nan")] * len(ws)
    for p, i in enumerate(order):
        vals = [u[i]]
        for q in (p - 1, p + 1):
            if 0 <= q < len(order) and runs[order[q]] == runs[i] and abs(ws[order[q]] - ws[i]) <= V.WINDOW_S + 1e-6:
                vals.append(u[order[q]])
        vals = [v for v in vals if not math.isnan(v)]
        out[i] = max(vals) if vals else float("nan")
    return out


def combined(a_cal, b_cal, a_other, b_other, ws_other, ws_cal, runs_other=None, runs_cal=None):
    """Combined score for the calibration windows and for another set of windows (evaluation or fit). Neighbourhoods never cross runs in either path."""
    fa, fb = ecdf(a_cal), ecdf(b_cal)

    def comb(a, b, ws, runs):
        ua = neighbourhood_max([fa(x) for x in a], ws, runs)
        ub = neighbourhood_max([fb(x) for x in b], ws, runs)
        return [float("nan") if (math.isnan(x) or math.isnan(y)) else min(x, y) for x, y in zip(ua, ub)]
    return comb(a_cal, b_cal, ws_cal, runs_cal), comb(a_other, b_other, ws_other, runs_other)


def budget_row(cal_s, ev_s, data):
    rows = {}
    for n in V.BUDGETS:
        thr, rate = P.threshold_for_budget(cal_s, data.cal_span, n)
        rows[str(n)] = None if thr is None else point(ev_s, thr, data)
    return rows


def levels():
    """The two owner-approved D-C limits, read from the pre-registered constants."""
    return (("page_grade", V.PAGE_BUDGET), ("review_queue", V.QUEUE_BUDGET))


GAP_S = 60.0       # family_eval.incidents merges flagged windows of one run at most this far apart


def _starts(flagged_ws, flagged_run=None):
    """Number of incidents among flagged windows given ALREADY sorted by (run, start): same merge rule as family_eval.incidents, vectorised."""
    n = len(flagged_ws)
    if n == 0:
        return 0
    brk = np.diff(flagged_ws) > GAP_S
    if flagged_run is not None:
        brk = brk | (flagged_run[1:] != flagged_run[:-1])
    return 1 + int(brk.sum())


def _cal_index(data):
    """Calibration windows sorted by (run, start), cached on the data object: -> (order, run codes, starts). Incidents never merge across distinct runs
    (same rule as family_eval.incidents and the evaluation-side counting)."""
    c = vars(data).get("_cal_cache")
    if c is None:
        rid = [str(w.get("run_id")) for w in data.cal]
        code = {r: i for i, r in enumerate(sorted(set(rid)))}
        runs = np.array([code[r] for r in rid], dtype=np.int64)
        ws = np.array([w["ws"] for w in data.cal], dtype=float)
        order = np.lexsort((ws, runs))
        c = data._cal_cache = (order, runs[order], ws[order])
    return c


def _cal_rate(scores, data, thr, span):
    order, runs, ws = _cal_index(data)
    s = np.asarray(scores, dtype=float)[order]
    fl = np.isfinite(s) & (s > thr)
    return _starts(ws[fl], runs[fl]) * DAY_S / span if span else None


def threshold_for_rate(cal_s, data, limit):
    """Matching rule, step 1 (no evaluation label is used): the MOST PERMISSIVE threshold (alert strictly above it) whose benign CALIBRATION incidents per day are at most
    `limit`. -> (threshold, calibration incidents/day, resolvable). Not resolvable means `limit` is below one incident per calibration span: the threshold then raises no
    calibration incident at all and the matching is only nominal."""
    cs = np.asarray(cal_s, dtype=float)
    vals = sorted({float(x) for x in cs if np.isfinite(x)})
    if not vals or not data.cal_span:
        return None, None, False
    resolvable = limit >= DAY_S / data.cal_span
    for t in [vals[0] - 1.0] + vals:                      # ascending: the first acceptable threshold is the most permissive
        r = _cal_rate(cs, data, t, data.cal_span)
        if r <= limit + 1e-12:
            return t, r, resolvable
    return None, None, resolvable


def _ben_index(data):
    """Benign evaluation windows sorted by (run, start), cached on the data object."""
    c = getattr(data, "_ben_cache", None)
    if c is None:
        ben = list(data.benign)
        ben.sort(key=lambda i: (str(data.ev[i]["run_id"]), data.ev[i]["ws"]))
        idx = np.array(ben, dtype=int)
        runs = np.array([hash(str(data.ev[i]["run_id"])) for i in ben], dtype=np.int64)
        ws = np.array([data.ev[i]["ws"] for i in ben], dtype=float)
        c = data._ben_cache = (idx, runs, ws)
    return c


def point(ev_s, thr, data):
    fl = P.flags(ev_s, thr)
    det = P.detected_runs(fl, data)
    idx, runs, ws = _ben_index(data)
    f = fl[idx]
    inc = _starts(ws[f], runs[f])
    fam = {}
    for k in det:
        fam[data.run_behaviour[k]] = fam.get(data.run_behaviour[k], 0) + 1
    return {"threshold": thr, "runs_detected": len(det), "runs": len(data.runs), "incidents_per_day": (inc * DAY_S / data.ben_span) if data.ben_span else None,
            "by_behaviour_detected": fam}


def threshold_for_realized_rate(ev_s, data, target):
    """Matching rule, step 2 (uses evaluation benign windows): the MOST PERMISSIVE threshold at which this scorer's realized benign evaluation incidents per day are at most
    `target`. Giving the single scorer this eval-side tuning can only help it, so it makes the gate harder, never easier."""
    s = np.asarray(ev_s, dtype=float)
    idx, runs, ws = _ben_index(data)
    sb = s[idx]
    vals = sorted({float(x) for x in sb if np.isfinite(x)})
    if not vals or not data.ben_span:
        return None
    for t in [vals[0] - 1.0] + vals:
        f = np.isfinite(sb) & (sb > t)
        if _starts(ws[f], runs[f]) * DAY_S / data.ben_span <= target + 1e-12:
            return t
    return None


def matched(cal_s, ev_s, data, limit, comb_rate=None):
    """One level. `cal`: threshold from calibration at the shared limit. `realized` (only when comb_rate is given): threshold matched to the realized benign incident rate of the combination."""
    thr, cr, resolvable = threshold_for_rate(cal_s, data, limit)
    out = {"limit": limit, "calibration_resolvable": resolvable, "calibration_incidents_per_day": cr,
           "at_calibration_limit": None if thr is None else point(ev_s, thr, data)}
    if comb_rate is not None:
        t2 = threshold_for_realized_rate(ev_s, data, comb_rate)
        out["at_combination_realized_rate"] = None if t2 is None else point(ev_s, t2, data)
    return out


def _no_regression(cp, ref):
    if cp is None:
        return False
    ok = True
    if ref is not None:
        for fam, k in ref["by_behaviour_detected"].items():
            ok &= cp["by_behaviour_detected"].get(fam, 0) >= k
    return bool(ok)


def gate(single_name, a, b, data, cal_scores, ev_scores, B=V.RESAMPLES, seed=V.SEED):
    """Combination of scorers a and b against the strongest eligible single scorer at the two owner-approved D-C limits: page-grade (V.PAGE_BUDGET) and review queue
    (V.QUEUE_BUDGET) incidents per endpoint-day. PRIMARY gate: at EACH level both the combination and the single scorer get a threshold by the same calibration-only rule
    (threshold_for_rate); no evaluation window selects any threshold. Pass needs ALL of: AUROC gain >= V.MIN_GAIN with the paired interval above 0, and for both levels:
    the combination's realized benign evaluation incidents/day within the limit, run recall not below the calibration-matched single, and no attack family detecting fewer runs.
    A single with no usable threshold counts as 0 runs. SENSITIVITY (descriptive, not in `criteria`/`passes`): the single scorer re-evaluated at the threshold that matches
    the combination's realized rate, which uses evaluation benign windows and can only favour the single scorer."""
    ws_ev = [w["ws"] for w in data.ev]
    ws_cal = [w["ws"] for w in data.cal]
    run_ev = [w.get("run_id") for w in data.ev]
    run_cal = [w.get("run_id") for w in data.cal]
    c_cal, c_ev = combined(cal_scores[a], cal_scores[b], ev_scores[a], ev_scores[b], ws_ev, ws_cal, run_ev, run_cal)
    diff = S.paired_auroc_diff(c_ev, ev_scores[single_name], data.y, data.groups, B, seed)
    crit = {"gain_at_least": bool(diff["point"] is not None and diff["point"] >= V.MIN_GAIN),
            "gain_interval_above_zero": bool(diff["ci"] is not None and diff["ci"][0] > 0)}
    lv, sens = {}, {}
    for lname, limit in levels():
        comb = matched(c_cal, c_ev, data, limit)
        cp = comb["at_calibration_limit"]
        sing = matched(cal_scores[single_name], ev_scores[single_name], data, limit, None if cp is None else cp["incidents_per_day"])
        sc, sr = sing["at_calibration_limit"], sing.get("at_combination_realized_rate")
        crit["%s_combination_within_limit" % lname] = bool(cp is not None and cp["incidents_per_day"] is not None and cp["incidents_per_day"] <= limit)
        base = sc["runs_detected"] if sc else 0
        crit["%s_recall_not_below_single_calibration_matched" % lname] = bool(cp is not None and cp["runs_detected"] >= base)
        crit["%s_no_family_regression_calibration_matched" % lname] = _no_regression(cp, sc)
        # DESCRIPTIVE sensitivity (uses evaluation benign windows to choose the single scorer's threshold): reported, never part of `criteria` or `passes`
        brs = sr["runs_detected"] if sr else 0
        sens[lname] = {"single_at_combination_realized_rate": sr,
                       "recall_not_below": bool(cp is not None and cp["runs_detected"] >= brs), "no_family_regression": _no_regression(cp, sr),
                       "note": "DESCRIPTIVE SENSITIVITY ONLY: the single scorer's threshold is tuned on evaluation benign windows; not used for the primary gate"}
        lv[lname] = {"limit": limit, "combination": comb, "single": sing}
    return {"pair": [a, b], "single": single_name, "auroc_diff": diff, "levels": lv, "combined_budgets": budget_row(c_cal, c_ev, data),
            "single_budgets": budget_row(cal_scores[single_name], ev_scores[single_name], data),
            "criteria": crit, "passes": all(crit.values()), "sensitivity_eval_matched": sens,
            "note": "dev windows: benign incidents/day are extrapolated from heavy back-to-back workloads and overstate a real day; a pass is a gate to further study, not a promotion"}
