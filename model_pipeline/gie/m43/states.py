"""The five input states for each candidate (an independent small copy of the logic used by the earlier observability view; nothing is imported from it).

  UNAVAILABLE            no usable input reached the mapping on this run. A zero here would be MISSING, not 'nothing happened'.
  DERIVED_OR_DUPLICATED  an exact constant multiple of another value that has input: it carries no independent information.
  PARTIALLY_OBSERVED     usable input exists but more than PARTIAL_SHARE of accepted events lack the needed field, or of paths sit at the length limit.
  AVAILABLE_NONZERO      usable input, fully observed, non-zero in at least one window.
  AVAILABLE_ZERO         usable input, fully observed, zero in every window: the check could run and found nothing.
A state is a statement about INPUT, never about detection. Precedence is the order above."""
from __future__ import annotations

import hashlib
import json

from . import vocab as V

UNAVAILABLE = "UNAVAILABLE"
DERIVED = "DERIVED_OR_DUPLICATED"
PARTIAL = "PARTIALLY_OBSERVED"
NONZERO = "AVAILABLE_NONZERO"
ZERO = "AVAILABLE_ZERO"
CLASSES = (UNAVAILABLE, DERIVED, PARTIAL, NONZERO, ZERO)


def exact_relations(rows, names, later_from):
    """Pairs (earlier a, later b) where b is an exact constant multiple of a in every window: non-zero in exactly the same windows, ratio constant to RATIO_TOL, at least
    MIN_SUPPORT windows. Only pairs whose LATER member has index >= later_from are tested (candidate columns come after the live columns)."""
    n = len(names)
    nz = [sum(1 for r in rows if r[i] > 0) for i in range(n)]
    out = []
    for i in range(n):
        if nz[i] < V.MIN_SUPPORT:
            continue
        for j in range(max(i + 1, later_from), n):
            if nz[j] != nz[i]:
                continue
            q0, ok = None, True
            for r in rows:
                a, b = r[i], r[j]
                if (a > 0) != (b > 0):
                    ok = False
                    break
                if a > 0:
                    q = b / a
                    if q0 is None:
                        q0 = q
                    elif abs(q - q0) > V.RATIO_TOL * abs(q0):
                        ok = False
                        break
            if ok and q0 is not None:
                out.append(dict(a=names[i], b=names[j], ratio=q0, support=nz[i]))
    return out


def classify(name, ev, nonzero_windows, windows, relations, cls_of):
    """ev: dict(applies, usable, pathdep, at_limit). relations: exact relations found. cls_of: {name: class} of candidates already decided (earlier columns).
    -> (class, [reasons])."""
    ap, us = ev["applies"], ev["usable"]
    if ap == 0:
        return UNAVAILABLE, ["no events of an accepted native type in this run"]
    if name in V.DIAGNOSTIC:
        return (NONZERO if nonzero_windows else ZERO), ["diagnostic count; not a feature, so coverage rules do not apply"]
    if us == 0:
        return UNAVAILABLE, ["%d events of an accepted type, none usable" % ap]
    derived = []
    for rel in relations:
        if rel["b"] == name and cls_of.get(rel["a"], NONZERO) != UNAVAILABLE:
            derived.append("exact constant multiple (x%.6g) of %s over %d windows" % (rel["ratio"], rel["a"], rel["support"]))
    if derived:
        return DERIVED, derived
    part = []
    cov = us / ap
    if cov < 1.0 - V.PARTIAL_SHARE:
        part.append("usable on %.1f%% of %d events of an accepted type" % (100.0 * cov, ap))
    if ev["pathdep"] and ev["at_limit"] / ev["pathdep"] > V.PARTIAL_SHARE:
        part.append("%.1f%% of paths are at the %d-byte agent limit (extension may be lost)" % (100.0 * ev["at_limit"] / ev["pathdep"], V.PATH_LIMIT))
    if part:
        return PARTIAL, part
    if nonzero_windows > 0:
        return NONZERO, ["usable input on %d events; non-zero in %d of %d windows" % (us, nonzero_windows, windows)]
    return ZERO, ["usable input on %d events, zero in all %d windows: the check could run and found nothing" % (us, windows)]


def masked(cls, value):
    """None where the candidate has no input (a zero there is missing, not zero)."""
    return None if cls == UNAVAILABLE else value


def digest(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()[:16]
