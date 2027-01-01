"""Small, dependency-light statistics for the study (numpy only). Every interval resamples WHOLE BLOCKS, never single windows."""
from __future__ import annotations

import math
from fractions import Fraction

import numpy as np

from . import vocab as V


def rank_avg(x):
    x = np.asarray(x, dtype=float)
    n = len(x)
    if n == 0:
        return x
    order = np.argsort(x, kind="mergesort")
    xs = x[order]
    flag = np.r_[True, xs[1:] != xs[:-1]]
    starts = np.flatnonzero(flag)
    ends = np.r_[starts[1:], n]
    avg = (starts + ends - 1) / 2.0 + 1.0
    out = np.empty(n)
    out[order] = avg[np.cumsum(flag) - 1]
    return out


def spearman(a, b):
    """Spearman rank correlation over the rows where both are finite. None if fewer than 3 rows or either side is constant."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    ok = np.isfinite(a) & np.isfinite(b)
    if ok.sum() < 3:
        return None
    a, b = a[ok], b[ok]
    if a.min() == a.max() or b.min() == b.max():
        return None
    ra, rb = rank_avg(a), rank_avg(b)
    return float(np.corrcoef(ra, rb)[0, 1])


def auroc(scores, y):
    """AUROC with attack = 1 (Mann-Whitney, ties count one half). NaN scores are excluded. None if a class is missing."""
    s = np.asarray(scores, dtype=float)
    y = np.asarray(y, dtype=int)
    ok = np.isfinite(s)
    s, y = s[ok], y[ok]
    n1 = int(y.sum())
    n0 = len(y) - n1
    if n1 == 0 or n0 == 0:
        return None
    r = rank_avg(s)
    return float((r[y == 1].sum() - n1 * (n1 + 1) / 2.0) / (n1 * n0))


def blocks_of(groups):
    """groups: one hashable key per row -> list of index arrays, one per distinct key, in a fixed (sorted by str) order."""
    idx = {}
    for i, g in enumerate(groups):
        idx.setdefault(g, []).append(i)
    return [np.array(idx[k], dtype=int) for k in sorted(idx, key=str)]


def resample(rng, blocks):
    pick = rng.integers(0, len(blocks), len(blocks))
    return np.concatenate([blocks[j] for j in pick]) if len(blocks) else np.array([], dtype=int)


def interval(vals):
    """95 % percentile interval [lo, hi] or None if empty."""
    if not len(vals):
        return None
    return [float(np.quantile(vals, 0.025)), float(np.quantile(vals, 0.975))]


def boot_abs_spearman(a, b, groups, B=V.RESAMPLES, seed=V.SEED):
    """|rho| with a block-bootstrap interval. status: OK, UNDEFINED (a side is constant or too few rows), or INTERVAL_UNDEFINED (too many unusable resamples)."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    ok = np.isfinite(a) & np.isfinite(b)
    rows = np.flatnonzero(ok)
    rho = spearman(a[rows], b[rows]) if len(rows) else None
    if rho is None:
        return {"status": "UNDEFINED", "rho": None, "abs_rho": None, "ci": None, "n": int(len(rows))}
    a, b = a[rows], b[rows]
    blocks = blocks_of([groups[i] for i in rows])
    rng = np.random.default_rng(seed)
    vals, bad = [], 0
    for _ in range(B):
        ii = resample(rng, blocks)
        r = spearman(a[ii], b[ii]) if len(ii) else None
        if r is None:
            bad += 1
        else:
            vals.append(abs(r))
    if bad > V.MAX_UNDEFINED_SHARE * B:
        return {"status": "INTERVAL_UNDEFINED", "rho": rho, "abs_rho": abs(rho), "ci": None, "n": int(len(rows)), "blocks": len(blocks), "unusable_resamples": bad}
    return {"status": "OK", "rho": rho, "abs_rho": abs(rho), "ci": interval(vals), "n": int(len(rows)), "blocks": len(blocks), "unusable_resamples": bad}


def coalert_point(fa, fb):
    fa = np.asarray(fa, dtype=bool)
    fb = np.asarray(fb, dtype=bool)
    n = len(fa)
    na, nb, both = int(fa.sum()), int(fb.sum()), int((fa & fb).sum())
    exp = (na * nb / n) if n else 0.0
    return {"n": n, "alerts_a": na, "alerts_b": nb, "observed": both, "expected": exp}


def ratio_of(observed, expected):
    """observed / expected, or None when the expected count is below V.MIN_EXPECTED (never a manufactured value)."""
    if expected < V.MIN_EXPECTED:
        return None
    return observed / expected


def boot_coalert(fa, fb, groups, B=V.RESAMPLES, seed=V.SEED):
    """Co-alert count against the independence expectation, with a block-bootstrap interval. The ratio and its interval are UNDEFINED (None) when the expected count is
    below V.MIN_EXPECTED or when more than V.MAX_UNDEFINED_SHARE of the resamples fall below it. Raw counts are always returned."""
    fa = np.asarray(fa, dtype=bool)
    fb = np.asarray(fb, dtype=bool)
    p = coalert_point(fa, fb)
    r = ratio_of(p["observed"], p["expected"])
    out = dict(p)
    out.update({"ratio": r, "ci": None, "status": "UNDEFINED_LOW_EXPECTED" if r is None else "OK", "excluded_resamples": None})
    if r is None:
        return out
    blocks = blocks_of(groups)
    rng = np.random.default_rng(seed)
    vals, excl = [], 0
    for _ in range(B):
        ii = resample(rng, blocks)
        q = coalert_point(fa[ii], fb[ii])
        x = ratio_of(q["observed"], q["expected"])
        if x is None:
            excl += 1
        else:
            vals.append(x)
    out["excluded_resamples"] = excl
    if excl > V.MAX_UNDEFINED_SHARE * B or not vals:
        out["ratio"], out["status"] = None, "INTERVAL_UNDEFINED"
        return out
    out["ci"] = interval(vals)
    return out


def is_saturated(co):
    """Post-hoc amendment M4.2-A1: either scorer flags at least V.SATURATION_SHARE of the scored benign windows. Exact rational comparison (no float boundary error).
    A record without counts is never called saturated."""
    n, a, b = co.get("n"), co.get("alerts_a"), co.get("alerts_b")
    if not n or a is None or b is None:
        return False
    return max(a, b) >= Fraction(str(V.SATURATION_SHARE)) * n


def max_attainable_ratio(co):
    """Post-hoc amendment M4.2-A2: the largest co-alert ratio a row could show, as an exact Fraction n / max(alerts_A, alerts_B). observed <= min(alerts_A, alerts_B) and
    expected = alerts_A x alerts_B / n, so ratio <= n / max(alerts). None if the counts are missing or neither scorer alerts."""
    n, a, b = co.get("n"), co.get("alerts_a"), co.get("alerts_b")
    if not n or a is None or b is None:
        return None
    m = max(a, b)
    if m == 0:
        return None
    return Fraction(n, m)


def is_low_power(co):
    """Amendment A2: the row could not show a ratio of V.INFORMATIVE_MAX_RATIO or more, so a ratio interval below 2 is no evidence of independence (either scorer flags more than half of the benign windows)."""
    r = max_attainable_ratio(co)
    return r is not None and r < Fraction(str(V.INFORMATIVE_MAX_RATIO))


def uninformative_reason(co, rule=V.RULE_CURRENT):
    """Why a row's co-alert evidence is UNINFORMATIVE under a rule set, or None. v1: never. A1: saturation. A2: saturation, then low ratio power (saturation is reported first)."""
    if rule not in V.RULES:
        raise ValueError("unknown rule set %r (expected one of %s)" % (rule, V.RULES))
    if rule in (V.RULE_A1, V.RULE_A2) and is_saturated(co):
        return "saturated"
    if rule == V.RULE_A2 and is_low_power(co):
        return "low_power"
    return None


def label_budget(rho, co, rule=V.RULE_CURRENT):
    """Per-budget label from the |rho| result and the co-alert result. An undefined |rho| can only give INCONCLUSIVE. rule=V.RULE_V1 gives the label of the original study
    version m42.study.v1 (reported as label_original); V.RULE_A1 adds the saturation rule (label_a1); V.RULE_A2 (default, the current rule) also makes a row UNINFORMATIVE when
    its largest attainable ratio is below 2."""
    if uninformative_reason(co, rule) is not None:
        return V.UNINFORMATIVE
    if rho["status"] != "OK" or rho["ci"] is None:
        return V.INCONCLUSIVE
    lo, hi = rho["ci"]
    ratio_ok = co["ratio"] is not None and co["ci"] is not None
    if lo >= V.RHO_DEPENDENT or (ratio_ok and co["ci"][0] >= V.RATIO_DEPENDENT):
        return V.DEPENDENT
    if hi < V.RHO_INDEPENDENT and ratio_ok and co["ci"][0] <= 1.0 <= co["ci"][1] and co["ci"][1] < V.RATIO_INDEPENDENT_UPPER:
        return V.INDEPENDENT
    return V.INCONCLUSIVE


def label_pair(rho, per_budget):
    """Overall: any DEPENDENT budget makes the pair DEPENDENT. INDEPENDENT needs at least one budget with a defined ratio and every such budget INDEPENDENT
    (budgets whose ratio is undefined are INCONCLUSIVE by label_budget and are ignored here; UNINFORMATIVE rows, amendments M4.2-A1 and A2, are ignored too). An undefined |rho| gives INCONCLUSIVE."""
    if rho["status"] != "OK" or rho["ci"] is None:
        return V.INCONCLUSIVE
    labs = {n: c for n, c in per_budget.items()}
    if any(l == V.DEPENDENT for _, l in labs.values()):
        return V.DEPENDENT
    if rho["ci"][0] >= V.RHO_DEPENDENT:
        return V.DEPENDENT
    defined = [l for co, l in labs.values() if co["ratio"] is not None and co["ci"] is not None and l != V.UNINFORMATIVE]
    if defined and all(l == V.INDEPENDENT for l in defined):
        return V.INDEPENDENT
    return V.INCONCLUSIVE


def exact_multiple(a, b):
    """If b = c * a on the windows where both are finite (same zero pattern, relative tolerance V.RATIO_TOL, at least V.MIN_SUPPORT windows with a non-zero value)
    return c, else None. c is 1 for identical vectors."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    ok = np.isfinite(a) & np.isfinite(b)
    a, b = a[ok], b[ok]
    nza, nzb = a != 0, b != 0
    if not np.array_equal(nza, nzb) or int(nza.sum()) < V.MIN_SUPPORT:
        return None
    r = b[nza] / a[nza]
    c = float(r[0])
    if c == 0 or not np.all(np.abs(r - c) <= V.RATIO_TOL * abs(c)):
        return None
    return c


def paired_auroc_diff(s1, s2, y, groups, B=V.RESAMPLES, seed=V.SEED):
    """AUROC(s1) - AUROC(s2) on the same windows with a paired block bootstrap (the same resampled blocks for both)."""
    s1 = np.asarray(s1, dtype=float)
    s2 = np.asarray(s2, dtype=float)
    y = np.asarray(y, dtype=int)
    p1, p2 = auroc(s1, y), auroc(s2, y)
    if p1 is None or p2 is None:
        return {"point": None, "ci": None, "a1": p1, "a2": p2, "usable": 0}
    blocks = blocks_of(groups)
    rng = np.random.default_rng(seed)
    d = []
    for _ in range(B):
        ii = resample(rng, blocks)
        x1, x2 = auroc(s1[ii], y[ii]), auroc(s2[ii], y[ii])
        if x1 is not None and x2 is not None:
            d.append(x1 - x2)
    ci = interval(d) if len(d) >= 0.95 * B else None
    return {"point": p1 - p2, "ci": ci, "a1": p1, "a2": p2, "usable": len(d)}


def boot_auroc(scores, y, groups, B=V.RESAMPLES, seed=V.SEED):
    s = np.asarray(scores, dtype=float)
    y = np.asarray(y, dtype=int)
    p = auroc(s, y)
    if p is None:
        return {"auroc": None, "ci": None, "usable": 0}
    blocks = blocks_of(groups)
    rng = np.random.default_rng(seed)
    v = []
    for _ in range(B):
        ii = resample(rng, blocks)
        x = auroc(s[ii], y[ii])
        if x is not None:
            v.append(x)
    return {"auroc": p, "ci": interval(v) if len(v) >= 0.95 * B else None, "usable": len(v)}


def jaccard(sa, sb):
    sa, sb = set(sa), set(sb)
    u = sa | sb
    return (len(sa & sb) / len(u)) if u else None
