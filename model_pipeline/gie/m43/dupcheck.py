"""Duplicate and correlation checks between the candidates and the live features (specification section 8). Descriptive only: windows of one entity are autocorrelated, so
nothing here is evidence of independence."""
from __future__ import annotations

import numpy as np

from . import vocab as V


def _ranks(x):
    """Average ranks (ties share the mean rank)."""
    order = np.argsort(x, kind="mergesort")
    xs = x[order]
    ranks = np.empty(len(x), dtype=float)
    i = 0
    n = len(x)
    while i < n:
        j = i
        while j + 1 < n and xs[j + 1] == xs[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return ranks


def spearman(x, y):
    """Spearman rank correlation, None when either side is constant or there are fewer than two points."""
    x = np.asarray(x, dtype=float)
    y = np.asarray(y, dtype=float)
    if len(x) < 2 or len(x) != len(y):
        return None
    rx, ry = _ranks(x), _ranks(y)
    sx, sy = rx.std(), ry.std()
    if sx == 0 or sy == 0:
        return None
    return float(np.mean((rx - rx.mean()) * (ry - ry.mean())) / (sx * sy))


def pair_correlations(rows, names, cand_from, skip=()):
    """Spearman over the windows where EITHER value is non-zero, for every candidate against every earlier column and later candidate. `skip`: candidate names with no input."""
    arr = np.asarray(rows, dtype=float) if rows else np.zeros((0, len(names)))
    out = []
    for j in range(cand_from, len(names)):
        if names[j] in skip:
            continue
        for i in range(len(names)):
            if i == j or (i >= cand_from and i > j) or names[i] in skip:
                continue
            m = (arr[:, i] > 0) | (arr[:, j] > 0)
            if int(m.sum()) < V.MIN_SUPPORT:
                continue
            rho = spearman(arr[m, i], arr[m, j])
            if rho is None:
                continue
            out.append(dict(a=names[i], b=names[j], rho=round(rho, 6), windows=int(m.sum()), flag=("DUPLICATE_CANDIDATE" if abs(rho) >= V.CORR_FLAG else "")))
    return out


def cooccurrence(rows, names):
    """Windows where two or more of the write, rename and unlink components are non-zero together."""
    idx = {n: names.index(n) for n in ("m43_write_rate", "m43_rename_rate", "m43_unlink_rate")}
    c = dict(any=0, write_rename=0, write_unlink=0, rename_unlink=0, all_three=0)
    for r in rows:
        w, rn, u = r[idx["m43_write_rate"]] > 0, r[idx["m43_rename_rate"]] > 0, r[idx["m43_unlink_rate"]] > 0
        if w or rn or u:
            c["any"] += 1
        c["write_rename"] += int(w and rn)
        c["write_unlink"] += int(w and u)
        c["rename_unlink"] += int(rn and u)
        c["all_three"] += int(w and rn and u)
    return c
