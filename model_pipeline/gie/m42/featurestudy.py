"""Feature-level independence on the evaluation entity-windows (v1 vectors), benign and attack separately. Descriptive: flags strong dependence and exact-multiple copies."""
from __future__ import annotations

import numpy as np

from . import stats as S
from . import vocab as V


def matrix(ev_windows, label):
    rows, groups = [], []
    for w in ev_windows:
        if (w["label"] == "malicious") != bool(label):
            continue
        for v in w["v1"].values():
            rows.append([np.nan if x is None else float(x) for x in v])
            groups.append((w["run_id"], w["p_start"]))
    return np.array(rows, dtype=float).reshape(len(rows), -1), groups


def boot_corr(X, groups, B=V.RESAMPLES, seed=V.SEED):
    """X: rows x columns without NaN. -> point Spearman matrix and 95 % interval of |rho| per pair from a block bootstrap (columns constant in a resample count as unusable)."""
    n, m = X.shape
    blocks = S.blocks_of(groups)
    rng = np.random.default_rng(seed)

    def corr(M):
        R = np.column_stack([S.rank_avg(M[:, j]) for j in range(M.shape[1])])
        sd = R.std(axis=0)
        if np.any(sd == 0):
            return None
        return np.corrcoef(R, rowvar=False)
    point = corr(X)
    vals = [[[] for _ in range(m)] for _ in range(m)]
    bad = 0
    for _ in range(B):
        ii = S.resample(rng, blocks)
        c = corr(X[ii]) if len(ii) else None
        if c is None:
            bad += 1
            continue
        for i in range(m):
            for j in range(i + 1, m):
                vals[i][j].append(abs(c[i, j]))
    return point, vals, bad


def study(ev_windows, names, B=V.RESAMPLES, seed=V.SEED):
    out = {}
    allX, _ = matrix(ev_windows, 0)
    allA, _ = matrix(ev_windows, 1)
    both = np.vstack([allX, allA]) if len(allA) else allX
    for label, tag in ((0, "benign"), (1, "attack")):
        X, groups = matrix(ev_windows, label)
        rec = {"entity_windows": int(len(X)), "constant_features": [], "pairs_flagged_dependent": [], "pairs_interval_undefined": 0, "pairs_tested": 0}
        if not len(X):
            out[tag] = rec
            continue
        ok = ~np.isnan(X).any(axis=1)
        rec["rows_dropped_nan"] = int((~ok).sum())
        X = X[ok]
        groups = [g for g, k in zip(groups, ok) if k]
        keep = [j for j in range(X.shape[1]) if X[:, j].min() != X[:, j].max()]
        rec["constant_features"] = [names[j] for j in range(X.shape[1]) if j not in keep]
        if len(keep) >= 2 and len(X) >= 3:
            point, vals, bad = boot_corr(X[:, keep], groups, B, seed)
            rec["unusable_resamples"] = bad
            if point is not None and bad <= V.MAX_UNDEFINED_SHARE * B:
                for a in range(len(keep)):
                    for b in range(a + 1, len(keep)):
                        rec["pairs_tested"] += 1
                        ci = S.interval(vals[a][b])
                        if ci and ci[0] >= V.RHO_DEPENDENT:
                            rec["pairs_flagged_dependent"].append({"a": names[keep[a]], "b": names[keep[b]], "rho": round(float(point[a, b]), 4), "abs_rho_ci95": [round(ci[0], 4), round(ci[1], 4)]})
            else:
                rec["pairs_interval_undefined"] = 1
        out[tag] = rec
    rel = []
    keepall = [j for j in range(both.shape[1]) if both[:, j].min() != both[:, j].max()] if len(both) else []
    for a in range(len(keepall)):
        for b in range(a + 1, len(keepall)):
            c = S.exact_multiple(both[:, keepall[a]], both[:, keepall[b]])
            if c is not None:
                rel.append({"a": names[keepall[a]], "b": names[keepall[b]], "b_equals_a_times": c})
    out["exact_multiples"] = rel
    out["note"] = "descriptive; windows of one entity are not independent; features constant in every window are listed, not correlated"
    return out
