"""Feature-level numbers for each candidate and the live feature it is compared with (specification sections 5 and 7). Counts and distributions only: no detection metric."""
from __future__ import annotations

import numpy as np

from . import vocab as V


def distribution(values):
    if not values:
        return dict(p50=None, p90=None, p99=None, max=None, distinct=0)
    a = np.asarray(values, dtype=float)
    return dict(p50=round(float(np.percentile(a, 50)), 6), p90=round(float(np.percentile(a, 90)), 6), p99=round(float(np.percentile(a, 99)), 6),
                max=round(float(a.max()), 6), distinct=int(len(np.unique(a))))


def changed_windows(rows, ci, vi):
    """(windows where the candidate is non-zero and the live value is zero, windows where the live value is non-zero and the candidate is zero, both non-zero)."""
    c_only = v_only = both = 0
    for r in rows:
        c, v = r[ci] > 0, r[vi] > 0
        c_only += int(c and not v)
        v_only += int(v and not c)
        both += int(c and v)
    return c_only, v_only, both
