"""Feature-level independence, descriptive. Two inputs, each reported separately for benign and attack windows:
  v1_entity : the locked 17-feature entity vectors. v1 carries NO observed-marker, so a feature that is zero in every window cannot be told apart from telemetry that does not
              exist; it is reported as CONSTANT_ZERO with zero_is_genuine UNKNOWN and never correlated. A missing value (None/NaN) is missing, never zero.
  v5_host   : the whole-host v5 vectors WITH their observed mask. Unobserved cells are NaN, so UNAVAILABLE, PARTIALLY_OBSERVED and a genuine observed zero are distinct.
Correlations are pairwise-complete (only windows where BOTH features are observed) and the windows left out are counted, so the impact of missing telemetry is reported, not hidden.
Exact-multiple relations carry evidence (support, blocks, violating windows, block-bootstrap interval of the share of supporting windows where the relation holds)."""
from __future__ import annotations

import numpy as np

from . import stats as S
from . import vocab as V

UNAVAILABLE, PARTIAL, CONST_ZERO, CONST_NONZERO, VARIABLE = "UNAVAILABLE", "PARTIALLY_OBSERVED", "CONSTANT_ZERO", "CONSTANT_NONZERO", "VARIABLE"
NEAR_SHARE = 0.99          # a relation holding in at least this share of its supporting windows is reported (exact if 100 %)


def matrix(ev_windows, label):
    rows, groups = [], []
    for w in ev_windows:
        if (w["label"] == "malicious") != bool(label):
            continue
        for v in w["v1"].values():
            rows.append([np.nan if x is None else float(x) for x in v])
            groups.append((w["run_id"], w["p_start"]))
    return (np.array(rows, dtype=float) if rows else np.zeros((0, 0))), groups


def matrix_v5(ev_windows, label):
    """Unobserved cells (mask false or a non-finite value) become NaN: they are never read as zero."""
    rows, groups = [], []
    for w in ev_windows:
        if (w["label"] == "malicious") != bool(label):
            continue
        x, m = w["v5_host"]["x"], w["v5_host"]["m"]
        rows.append([float(v) if (bool(k) and v is not None and np.isfinite(float(v))) else np.nan for v, k in zip(x, m)])
        groups.append((w["run_id"], w["p_start"]))
    return (np.array(rows, dtype=float) if rows else np.zeros((0, 0))), groups


def profile(col, zero_note):
    col = np.asarray(col, dtype=float)
    n = len(col)
    fin = np.isfinite(col)
    obs = int(fin.sum())
    rec = {"windows": n, "observed": obs, "observed_share": (obs / n) if n else None}
    if obs == 0:
        rec["class"] = UNAVAILABLE
        return rec
    v = col[fin]
    rec["nonzero_share_of_observed"] = float((v != 0).mean())
    if obs < n:
        rec["class"] = PARTIAL
        rec["constant_on_observed"] = bool(v.min() == v.max())
    elif v.min() == v.max():
        rec["class"] = CONST_ZERO if v[0] == 0 else CONST_NONZERO
        if v[0] == 0:
            rec["zero_is_genuine"] = zero_note
    else:
        rec["class"] = VARIABLE
    return rec


def boot_corr(X, groups, B=V.RESAMPLES, seed=V.SEED):
    """X: rows x columns without NaN (fast path). -> point Spearman matrix, per-pair |rho| resamples, number of unusable resamples."""
    n, m = X.shape
    blocks = S.blocks_of(groups)
    rng = np.random.default_rng(seed)

    def corr(M):
        R = np.column_stack([S.rank_avg(M[:, j]) for j in range(M.shape[1])])
        if np.any(R.std(axis=0) == 0):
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


def relation_evidence(a, b, groups, B=V.RESAMPLES, seed=V.SEED):
    """Evidence for b = c * a over the windows where both are observed. Supporting windows are those where either is non-zero. -> dict, or None when the support is too small
    or there is no window with both non-zero (no constant exists). Reports a relation that holds in at least NEAR_SHARE of its supporting windows; `exact` is true only if it holds in all."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    ok = np.isfinite(a) & np.isfinite(b)
    a, b = a[ok], b[ok]
    g = [k for k, f in zip(groups, ok) if f]
    supp = (a != 0) | (b != 0)
    if int(supp.sum()) < V.MIN_SUPPORT:
        return None
    both = (a != 0) & (b != 0)
    if not both.any():
        return None
    c = float(np.median(b[both] / a[both]))
    if c == 0:
        return None
    holds = both & (np.abs(b - c * a) <= V.RATIO_TOL * np.abs(c * a) + 0.0)
    a_s, h = a[supp], holds[supp]
    gs = [k for k, f in zip(g, supp) if f]
    share = float(h.mean())
    if share < NEAR_SHARE:
        return None
    blocks = S.blocks_of(gs)
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(B):
        ii = S.resample(rng, blocks)
        vals.append(float(h[ii].mean()) if len(ii) else np.nan)
    vals = [x for x in vals if not np.isnan(x)]
    viol_blocks = sum(1 for blk in blocks if not h[blk].all())
    return {"b_equals_a_times": c, "exact": bool(h.all()), "support_windows": int(supp.sum()), "support_blocks": len(blocks), "holds_share": share,
            "holds_share_ci95": S.interval(vals), "violating_windows": int((~h).sum()), "violating_blocks": viol_blocks,
            "violation_per_block_upper95": (1.0 - 0.025 ** (1.0 / len(blocks))) if (viol_blocks == 0 and blocks) else None}


def _study_matrix(X, groups, names, B, seed, zero_note):
    rec = {"rows": int(len(X)), "features": {}, "pairs_tested": 0, "pairs_flagged_dependent": [], "pairs_interval_undefined": 0, "pairs_skipped_low_support": 0, "relations": []}
    if not len(X):
        return rec
    rec["rows_with_any_missing"] = int((~np.isfinite(X)).any(axis=1).sum())
    rec["rows_with_any_missing_share"] = rec["rows_with_any_missing"] / len(X)
    prof = {names[j]: profile(X[:, j], zero_note) for j in range(X.shape[1])}
    rec["features"] = prof
    for key, cls in (("unavailable_features", (UNAVAILABLE,)), ("partially_observed_features", (PARTIAL,)), ("constant_zero_features", (CONST_ZERO,)),
                     ("constant_nonzero_features", (CONST_ZERO, CONST_NONZERO))):
        rec[key] = [n for n, p in prof.items() if p["class"] in cls]
    rec["constant_features"] = [n for n, p in prof.items() if p["class"] in (CONST_ZERO, CONST_NONZERO)]
    # partially observed features stay in: pairwise-complete, with the windows left out counted per pair
    keep = [j for j in range(X.shape[1]) if prof[names[j]]["class"] in (VARIABLE, PARTIAL)]
    complete = not np.isnan(X[:, keep]).any() if keep else True
    if len(keep) >= 2 and len(X) >= 3:
        if complete:
            point, vals, bad = boot_corr(X[:, keep], groups, B, seed)
            rec["unusable_resamples"] = bad
            ok_all = point is not None and bad <= V.MAX_UNDEFINED_SHARE * B
            for a in range(len(keep)):
                for b in range(a + 1, len(keep)):
                    rec["pairs_tested"] += 1
                    if not ok_all:
                        rec["pairs_interval_undefined"] += 1
                        continue
                    ci = S.interval(vals[a][b])
                    if ci and ci[0] >= V.RHO_DEPENDENT:
                        rec["pairs_flagged_dependent"].append({"a": names[keep[a]], "b": names[keep[b]], "rho": round(float(point[a, b]), 4), "abs_rho_ci95": [round(ci[0], 4), round(ci[1], 4)],
                                                               "n_complete": int(len(X)), "windows_excluded_missing": 0})
        else:
            for a in range(len(keep)):
                for b in range(a + 1, len(keep)):
                    ja, jb = keep[a], keep[b]
                    both = np.isfinite(X[:, ja]) & np.isfinite(X[:, jb])
                    if int(both.sum()) < V.MIN_SUPPORT:
                        rec["pairs_skipped_low_support"] += 1
                        continue
                    rec["pairs_tested"] += 1
                    r = S.boot_abs_spearman(X[:, ja], X[:, jb], groups, B, seed)
                    if r["status"] != "OK" or r["ci"] is None:
                        rec["pairs_interval_undefined"] += 1
                        continue
                    if r["ci"][0] >= V.RHO_DEPENDENT:
                        rec["pairs_flagged_dependent"].append({"a": names[ja], "b": names[jb], "rho": round(float(r["rho"]), 4), "abs_rho_ci95": [round(r["ci"][0], 4), round(r["ci"][1], 4)],
                                                               "n_complete": int(both.sum()), "windows_excluded_missing": int(len(X) - both.sum())})
    for a in range(X.shape[1]):
        for b in range(a + 1, X.shape[1]):
            if prof[names[a]]["class"] in (UNAVAILABLE, CONST_ZERO, CONST_NONZERO) or prof[names[b]]["class"] in (UNAVAILABLE, CONST_ZERO, CONST_NONZERO):
                continue
            ev = relation_evidence(X[:, a], X[:, b], groups, B, seed)
            if ev is not None:
                rec["relations"].append({"a": names[a], "b": names[b], **ev})
    return rec


def study(ev_windows, names, B=V.RESAMPLES, seed=V.SEED, v5_names=None):
    """v1 entity vectors (names = v1 names) and, when v5_names is given and the windows carry v5_host, the v5 vectors with their observed masks."""
    out = {"v1_entity": {}, "note": "descriptive; windows of one entity are not independent; intervals resample whole blocks; a missing value is never read as zero; v1 has no observed marker"}
    for label, tag in ((0, "benign"), (1, "attack")):
        X, groups = matrix(ev_windows, label)
        out["v1_entity"][tag] = _study_matrix(X, groups, names, B, seed, "UNKNOWN: v1 vectors carry no observed marker, so zero cannot be told apart from absent telemetry")
    if v5_names:
        out["v5_host"] = {}
        for label, tag in ((0, "benign"), (1, "attack")):
            X, groups = matrix_v5(ev_windows, label)
            out["v5_host"][tag] = _study_matrix(X, groups, v5_names, B, seed, "observed: the feature's observed mask was true in every window")
    # backward-compatible views used by the report
    out["benign"], out["attack"] = out["v1_entity"]["benign"], out["v1_entity"]["attack"]
    out["exact_multiples"] = [{"a": r["a"], "b": r["b"], "b_equals_a_times": r["b_equals_a_times"], "exact": r["exact"], "label": tag}
                              for tag in ("benign", "attack") for r in out["v1_entity"][tag]["relations"]]
    return out
