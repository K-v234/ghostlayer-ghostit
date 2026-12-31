"""The five states, decided per feature and per platform from what the platform's own events showed. A state is a statement about INPUT, never about detection.

  UNAVAILABLE         no usable input reached the extractor on this platform (or the contract says no input exists). A zero here is MISSING, not 'nothing happened'.
  DERIVED_OR_DUPLICATED  the number is an estimate of, or an exact multiple of, another feature that is itself available: it carries no independent information.
  PARTIALLY_OBSERVED  usable input exists but part of it is lost or ignored (a field missing on more than PARTIAL_SHARE of events, paths at the length limit, or the same
                      behaviour reported under an event name the extractor does not accept).
  AVAILABLE_NONZERO   usable input exists, fully observed, and the value is non-zero in at least one window.
  AVAILABLE_ZERO      usable input exists, fully observed, and the value is zero in every window: a genuine zero (the extractor could have counted and found nothing).

Precedence is the order above: a feature with no input is UNAVAILABLE even if a duplicate relation exists; an estimate of an unavailable feature is not 'derived'."""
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
WRITE_FEATURES = ("file_write_rate", "file_entropy_delta", "unique_file_ext_writes")


def exact_relations(rows, names):
    """Pairs (a earlier, b later) where b is an exact constant multiple of a over every entity-window: both non-zero in exactly the same windows, ratio constant to RATIO_TOL,
    at least MIN_SUPPORT windows. `rows` holds the windows with any non-zero value (all-zero windows cannot disagree)."""
    n = len(names)
    nz = [sum(1 for r in rows if r[i] > 0) for i in range(n)]
    out = []
    for i in range(n):
        if nz[i] < V.MIN_SUPPORT:
            continue
        for j in range(i + 1, n):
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


def _evidence(name, tally, nz, windows):
    r = tally.f[name]
    cand = dict(tally.cand.get(name, {}))
    ap, us = r["applies"], r["usable"]
    return dict(
        applies=ap, usable=us, coverage=(us / ap if ap else None),
        pathdep=r["pathdep"], at_limit=r["at_limit"], at_limit_share=(r["at_limit"] / r["pathdep"] if r["pathdep"] else None),
        ext_share=(r["ext"] / r["pathdep"] if r["pathdep"] else None),
        components=dict(r["comp"]), candidates=cand, candidate_events=sum(cand.values()),
        nonzero_windows=nz.get(name, 0), windows=windows)


def classify_platform(tally, nz, windows, rows):
    """-> {feature: record}. tally: tally.Tally; nz: {feature: windows with value > 0}; windows: number of entity-windows; rows: windows with any non-zero value."""
    v1 = tally.v1
    names = list(v1.BEHAVIORAL_FEATURES)
    contract = v1.FEATURE_CONTRACT
    rels = exact_relations(rows, names)
    rec = {}
    # pass 1: input exists or not
    for name in names:
        ev = _evidence(name, tally, nz, windows)
        c = contract.get(name, {})
        also = ["contract:%s" % c.get("status", "?")]
        if c.get("caveat"):
            also.append("contract caveat: %s" % c["caveat"])
        cls, why = None, []
        if name in v1.UNAVAILABLE_FEATURES:
            cls, why = UNAVAILABLE, ["contract: constant 0.0, needs per-entity session history; no input exists"]
        elif name == "shadow_delete_ct" and tally.shadow["exact"] == 0 and tally.shadow["near_miss"] > 0:
            cls = UNAVAILABLE
            why = ["%d events carry a listed program name with a different spelling (e.g. with .exe) and none matches exactly; the extractor cannot count them" % tally.shadow["near_miss"]]
            ev["near_miss"] = tally.shadow["near_miss"]
        elif ev["usable"] == 0:
            cls = UNAVAILABLE
            why = ["no usable input in %d events (%d events of an accepted type, 0 with the needed field)" % (tally.n, ev["applies"])]
            if ev["candidate_events"]:
                why.append("the behaviour appears under other event names the extractor ignores: %s" % json.dumps(ev["candidates"], sort_keys=True))
            if name in WRITE_FEATURES and tally.open_events and not tally.open_flags_nonzero:
                why.append("%d open events were seen but the flags field is zero on every one, so a read cannot be told from a write" % tally.open_events)
            if name == "file_write_rate" and ev["components"]:
                why.append("the value is built only from non-write components: %s" % json.dumps(ev["components"], sort_keys=True))
        rec[name] = dict(feature=name, platform=tally.platform, cls=cls, reason=why, evidence=ev, also=also, relations=[])
    # pass 2: the rest
    for name in names:
        r = rec[name]
        if r["cls"]:
            continue
        ev = r["evidence"]
        for rel in rels:
            if name in (rel["a"], rel["b"]):
                other = rel["a"] if name == rel["b"] else rel["b"]
                r["relations"].append(dict(other=other, ratio=(rel["ratio"] if name == rel["b"] else 1.0 / rel["ratio"]), support=rel["support"]))
        derived = []
        if name in v1.ESTIMATED_FEATURES:
            derived.append("contract: estimated, not measured (a connection count x a constant)")
        for rel in rels:
            if rel["b"] == name and rec[rel["a"]]["cls"] != UNAVAILABLE:
                derived.append("exact constant multiple (x%.6g) of %s over %d windows" % (rel["ratio"], rel["a"], rel["support"]))
        if derived:
            r["cls"], r["reason"] = DERIVED, derived
            continue
        part = []
        if ev["coverage"] is not None and ev["coverage"] < 1.0 - V.PARTIAL_SHARE:
            part.append("required field present on %.1f%% of %d events of an accepted type" % (100.0 * ev["coverage"], ev["applies"]))
        if ev["at_limit_share"] is not None and ev["at_limit_share"] > V.PARTIAL_SHARE:
            part.append("%.1f%% of paths are at the %d-byte agent limit (extension may be lost)" % (100.0 * ev["at_limit_share"], V.PATH_LIMIT))
        if ev["candidate_events"]:
            part.append("%d events of the same behaviour arrive under names the extractor ignores: %s" % (ev["candidate_events"], json.dumps(ev["candidates"], sort_keys=True)))
        if part:
            r["cls"], r["reason"] = PARTIAL, part
            continue
        if ev["nonzero_windows"] > 0:
            r["cls"], r["reason"] = NONZERO, ["usable input on %d events; non-zero in %d of %d windows" % (ev["usable"], ev["nonzero_windows"], windows)]
        else:
            r["cls"], r["reason"] = ZERO, ["usable input on %d events, value zero in all %d windows: the extractor could count and found nothing" % (ev["usable"], windows)]
    for name in names:
        if rec[name]["cls"] == UNAVAILABLE:
            for rel in rels:
                if name in (rel["a"], rel["b"]):
                    other = rel["a"] if name == rel["b"] else rel["b"]
                    rec[name]["relations"].append(dict(other=other, ratio=(rel["ratio"] if name == rel["b"] else 1.0 / rel["ratio"]), support=rel["support"]))
    return rec


def masked_vector(records, vec):
    """The 17 values with None where the platform has no input (a zero there is missing, not zero). Order is the live feature order."""
    names = list(records.keys())
    if len(vec) != len(names):
        raise ValueError("vector must have %d values" % len(names))
    return [None if records[n]["cls"] == UNAVAILABLE else v for n, v in zip(names, vec)]


def states(records):
    return {n: r["cls"] for n, r in records.items()}


def digest(records):
    """sha256 (first 16 hex) of the states and the counts they rest on: two runs over the same input must give the same value."""
    flat = {n: dict(cls=r["cls"], evidence=r["evidence"], relations=[dict(other=x["other"], support=x["support"]) for x in r["relations"]]) for n, r in records.items()}
    return hashlib.sha256(json.dumps(flat, sort_keys=True, default=str).encode()).hexdigest()[:16]
