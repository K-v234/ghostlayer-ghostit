"""Run-level statistics for M4.1d. Whole RUNS are resampled (windows of one run stay together). NaN scores (UNSCORABLE) are excluded from both classes of the scorer
that produced them, are counted, and are never read as benign. Fixed seeds."""
from __future__ import annotations

import math
from collections import defaultdict

import numpy as np

Q95 = (0.025, 0.975)
Q983 = (0.0085, 0.9915)            # 98.3 %: stricter interval because three candidates are tested per platform


def _auroc(s, y):
    s, y = np.asarray(s, dtype=float), np.asarray(y)
    ok = ~np.isnan(s)
    s, y = s[ok], y[ok]
    if not len(y) or y.sum() in (0, len(y)):
        return None
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(y, s))


def auroc(scores, labels):
    r = _auroc(scores, [1 if x else 0 for x in labels])
    return None if r is None else round(r, 4)


def _groups(groups):
    keys = sorted(set(groups), key=str)
    idx = defaultdict(list)
    for i, g in enumerate(groups):
        idx[g].append(i)
    return keys, idx


def _draws(keys, B, seed):
    rng = np.random.default_rng(seed)
    return [rng.integers(0, len(keys), len(keys)) for _ in range(B)]


def mean_auroc(score_sets, y, ii):
    vals = [_auroc(np.asarray(s, dtype=float)[ii], y[ii]) for s in score_sets]
    vals = [v for v in vals if v is not None]
    return float(np.mean(vals)) if vals else None


def run_bootstrap(scores, labels, groups, B=1000, seed=0):
    """95 % interval of the AUROC of one scorer. -> {auroc, ci95, resamples}"""
    keys, idx = _groups(groups)
    y = np.array([1 if x else 0 for x in labels])
    s = np.asarray(scores, dtype=float)
    out = []
    for d in _draws(keys, B, seed):
        ii = np.array([i for j in d for i in idx[keys[j]]], dtype=int)
        v = _auroc(s[ii], y[ii])
        if v is not None:
            out.append(v)
    full = _auroc(s, y)
    return {"auroc": None if full is None else round(full, 4), "ci95": ([round(float(np.quantile(out, q)), 4) for q in Q95] if len(out) >= 20 else None), "resamples": len(out)}


def paired_diff(scores_a, scores_b, labels, groups, B=1000, seed=0):
    """scores_a / scores_b: LISTS of score lists (one per seed; a single scorer is a one-element list). Same windows. Per resample the AUROC of each list is averaged
    and b is subtracted from a. -> {mean_diff, ci95, ci983, resamples, nan_a, nan_b}. Each scorer is scored on the windows it can score (NaN excluded, never benign)."""
    keys, idx = _groups(groups)
    y = np.array([1 if x else 0 for x in labels])
    A = [np.asarray(s, dtype=float) for s in scores_a]
    Bs = [np.asarray(s, dtype=float) for s in scores_b]
    allw = np.arange(len(y))
    fa, fb = mean_auroc(A, y, allw), mean_auroc(Bs, y, allw)
    diffs = []
    for d in _draws(keys, B, seed):
        ii = np.array([i for j in d for i in idx[keys[j]]], dtype=int)
        a, b = mean_auroc(A, y, ii), mean_auroc(Bs, y, ii)
        if a is not None and b is not None:
            diffs.append(a - b)
    res = {"auroc_a": None if fa is None else round(fa, 4), "auroc_b": None if fb is None else round(fb, 4),
           "mean_diff": None if (fa is None or fb is None) else round(fa - fb, 4), "resamples": len(diffs),
           "nan_windows_a": int(sum(np.isnan(A[0]))), "nan_windows_b": int(sum(np.isnan(Bs[0]))), "ci95": None, "ci983": None}
    if len(diffs) >= 20:
        res["ci95"] = [round(float(np.quantile(diffs, q)), 4) for q in Q95]
        res["ci983"] = [round(float(np.quantile(diffs, q)), 4) for q in Q983]
    return res


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((c - r) / d, 3), round((c + r) / d, 3)]


def ranks(v):
    v = np.asarray(v, dtype=float)
    order = np.argsort(v, kind="mergesort")
    r = np.empty(len(v))
    i = 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and v[order[j + 1]] == v[order[i]]:
            j += 1
        r[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return r


def spearman(a, b):
    a, b = np.asarray(a, dtype=float), np.asarray(b, dtype=float)
    ok = ~(np.isnan(a) | np.isnan(b))
    if ok.sum() < 3:
        return None
    ra, rb = ranks(a[ok]), ranks(b[ok])
    if ra.std() == 0 or rb.std() == 0:
        return None
    return round(float(np.corrcoef(ra, rb)[0, 1]), 4)


def quantiles(v, qs=(0.0, 0.5, 0.9, 0.95, 0.99, 1.0)):
    v = np.asarray([x for x in v if not (isinstance(x, float) and math.isnan(x))], dtype=float)
    if not len(v):
        return None
    return {str(q): round(float(np.quantile(v, q)), 4) for q in qs}
