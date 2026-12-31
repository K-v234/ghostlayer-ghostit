"""W9 baseline behaviour. EVERYTHING returned by synthetic_* is SYNTHETIC: injected into real benign vectors on purpose, labelled as such in every field, and never evidence of
detection or of real attacks. The real-capture absorption measure is analysis.round_over_round. Parameters below are fixed before any run.
Scoring uses the real EntityBaseline (anomaly_score = entity 60 % + population 40 %), learn only below 0.65, no forest (the forest term only lowers a blend)."""
from __future__ import annotations

import math
import os
import re

from model_pipeline.gie import candidates as CAND

from .recorder import Recorder, _fv

SYNTH = "SYNTHETIC: injected into real benign vectors; not an attack and not a detection result"
WARM_WINDOWS = 120
HORIZON = 400
STEPS = (2.0, 5.0, 10.0)                    # sustained multiplicative step of one feature
RAMPS = ((1.0, 3.0), (1.0, 5.0), (1.0, 10.0))   # slow drift: multiplier rises linearly over HORIZON windows
LIVE_ALERT = CAND.LIVE_ALERT
COLD_WINDOWS = 40


def engine_entity_cap():
    """Read from the live engine's source text (not imported): the per-entity state cap and how it is evicted."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    txt = open(os.path.join(root, "detection", "behavioral", "engine.py"), encoding="utf-8").read()
    m = re.search(r'_MAX_ENTITIES\s*=\s*int\(.*?"GHOST_BEHAVIORAL_MAX_ENTITIES",\s*"(\d+)"', txt, re.S)
    return {"cap": int(m.group(1)) if m else None, "eviction": "oldest entity (insertion order) is evicted when the cap is reached (engine.py, CODE-DERIVED)",
            "source": "detection/behavioral/engine.py, read as text"}


def busiest_entity_series(windows):
    """Real benign vectors of the entity present in the most windows (ties: name order), in time order. -> (entity, [17-value vectors])"""
    cnt, series = {}, {}
    for w in sorted(windows, key=lambda w: w["ws"]):
        for e, v in w["v1"].items():
            cnt[e] = cnt.get(e, 0) + 1
            series.setdefault(e, []).append(v)
    if not cnt:
        return None, []
    ent = sorted(cnt, key=lambda e: (-cnt[e], e))[0]
    return ent, series[ent]


def _pick_feature(rec, series):
    names = rec.names
    best, bi = -1.0, None
    for i in range(len(names)):
        vals = [v[i] for v in series[:WARM_WINDOWS] if v[i] is not None and not (isinstance(v[i], float) and math.isnan(v[i]))]
        m = sum(vals) / len(vals) if vals else 0.0
        if m > best:
            best, bi = m, i
    return bi


def _warm(rec, series):
    b = rec.Quiet("synthetic_entity")
    for v in series[:WARM_WINDOWS]:
        fv, _ = _fv(rec.names, v)
        if b.anomaly_score(fv) < LIVE_ALERT:
            b.update(fv)
    return b


def _run(rec, series, mult_at):
    """Feed real windows after the warm-up with feature `fi` multiplied by mult_at(t). -> per-step (score, a_f)."""
    fi = _pick_feature(rec, series)
    b = _warm(rec, series)
    tail = series[WARM_WINDOWS:] or series
    out = []
    for t in range(HORIZON):
        v = list(tail[t % len(tail)])
        x = 0.0 if (v[fi] is None or (isinstance(v[fi], float) and math.isnan(v[fi]))) else v[fi]
        v[fi] = x * mult_at(t)
        fv, _ = _fv(rec.names, v)
        score = b.anomaly_score(fv)
        tr = b.trackers[rec.names[fi]]
        a = min(tr.peek(fv[rec.names[fi]]) / 3.0, 1.0) if tr.is_warmed_up else 0.0
        out.append((score, a))
        if score < LIVE_ALERT:
            b.update(fv)
    return rec.names[fi], out


def synthetic_drift(windows):
    ent, series = busiest_entity_series(windows)
    if len(series) < WARM_WINDOWS + 10:
        return {"label": SYNTH, "status": "UNSCORABLE", "reason": "fewer than %d real windows for the busiest entity" % (WARM_WINDOWS + 10)}
    rec = Recorder()
    res = {"label": SYNTH, "entity": ent, "real_windows_available": len(series), "warm_windows": WARM_WINDOWS, "horizon": HORIZON, "live_alert": LIVE_ALERT, "steps": {}, "ramps": {}}
    for m in STEPS:
        f, o = _run(rec, series, lambda t, m=m: m)
        res["steps"]["x%g" % m] = _summ(f, o)
    for lo, hi in RAMPS:
        f, o = _run(rec, series, lambda t, lo=lo, hi=hi: lo + (hi - lo) * t / (HORIZON - 1))
        res["ramps"]["x%g_to_x%g" % (lo, hi)] = _summ(f, o)
    return res


def _summ(feature, out):
    sc, a = [x[0] for x in out], [x[1] for x in out]
    first = next((i for i, s in enumerate(sc) if s >= LIVE_ALERT), None)
    peak_i = max(range(len(a)), key=lambda i: a[i])
    back = next((i for i in range(peak_i, len(a)) if a[i] < 0.33), None)
    return {"feature": feature, "max_entity_plus_population_score": round(max(sc), 4), "first_window_at_or_above_live_alert": first,
            "peak_feature_a": round(a[peak_i], 4), "peak_window": peak_i, "windows_after_peak_until_feature_a_below_0.33": None if back is None else back - peak_i,
            "final_window_feature_a": round(a[-1], 4)}


def synthetic_rename(windows):
    """A renamed program is a new entity key. The same real vectors are scored by the entity's warmed baseline and by a fresh (cold) baseline."""
    ent, series = busiest_entity_series(windows)
    if len(series) < WARM_WINDOWS + COLD_WINDOWS:
        return {"label": SYNTH, "status": "UNSCORABLE", "reason": "not enough real windows"}
    rec = Recorder()
    fi = _pick_feature(rec, series)
    warm, cold = _warm(rec, series), rec.Quiet("renamed_entity")
    rows = []
    for t in range(COLD_WINDOWS):
        v = list(series[WARM_WINDOWS + t])
        v[fi] = (0.0 if v[fi] is None or (isinstance(v[fi], float) and math.isnan(v[fi])) else v[fi]) * 10.0
        fv, _ = _fv(rec.names, v)
        rows.append((warm._entity_score(fv), cold._entity_score(fv), cold._population_score(fv)))
        if warm.anomaly_score(fv) < LIVE_ALERT:
            warm.update(fv)
        if cold.anomaly_score(fv) < LIVE_ALERT:
            cold.update(fv)
    return {"label": SYNTH, "entity": ent, "x10_on_feature": rec.names[fi], "windows": COLD_WINDOWS,
            "warmed_entity_score_max": round(max(r[0] for r in rows), 4), "cold_entity_score_max": round(max(r[1] for r in rows), 4),
            "cold_entity_score_is_zero_until_warm": all(r[1] == 0.0 for r in rows[:19]), "cold_population_score_max": round(max(r[2] for r in rows), 4),
            "meaning": "a renamed program starts with no warmed feature, so its entity score is 0 until its trackers have 20 windows; only the fixed population range applies in the meantime"}


def entity_cap_headroom(base_windows, eval_windows):
    cap = engine_entity_cap()
    ents = set()
    peak = 0
    for w in list(base_windows) + list(eval_windows):
        ents.update(w["v1"].keys())
        peak = max(peak, len(w["v1"]))
    return dict(cap, distinct_entities_in_caches=len(ents), max_entities_in_one_window=peak,
                headroom_ratio=(round(cap["cap"] / len(ents), 1) if cap["cap"] and ents else None),
                note="real caches (one machine each); the live cap is per engine process, so one lab machine says little about a fleet")
