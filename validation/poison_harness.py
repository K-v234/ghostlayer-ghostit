"""P5-1: slow-and-low poisoning measurement for the behavioural ENTITY BASELINE (offline; reads the real baseline code, changes nothing).

Question: how far can an attacker who knows the score move an entity's behaviour without ever raising an alert, and does the baseline
then accept that behaviour as normal?  The real `EntityBaseline` (detection/behavioral/baseline.py) is driven window by window. The
attacker is an ORACLE: every window it picks the largest step toward its target that the current baseline still scores below the alert
threshold, exactly the windows the engine would learn from (engine.py: an alerted window is never learned, AI-04). That is the strongest
attacker against this component alone, so the numbers are a worst case for the baseline, not a prediction for a real intruder.

What is NOT measured (stated so a result is not read as more than it is):
  * the isolation forest (its score adds 0.3 * iso when positive), the CADE adversarial-drift detector and the PSI detector are left out,
    so this says what the entity baseline ALONE accepts, not what the whole engine does;
  * the alert threshold is a parameter (default 0.65, kept in step with engine.py by a source-level test); nothing here changes it;
  * synthetic benign windows (seeded noise around the middle of the archetype's P10..P90 range), not a real endpoint.

Everything is seeded and deterministic. Running it writes only into a temporary directory.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import tempfile
from typing import Any, Dict, List, Optional

ALERT = 0.65        # engine.py ANOMALY_SCORE_ALERT (a test keeps this in step)
WINDOW_S = 15       # seconds of events per behavioural window


def _load():
    """The behavioural package is imported the way its own tests do (top-level `behavioral`), without pulling in the detection engine."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "detection")
    if path not in sys.path:
        sys.path.insert(0, path)
    from behavioral import baseline as B  # noqa: WPS433 (deliberate local import)
    from behavioral.features import BEHAVIORAL_FEATURES as F
    return B, list(F)


def benign_centre(archetype: str = "Workstation") -> Dict[str, float]:
    """Middle of the archetype's P10..P90 range for every feature."""
    B, F = _load()
    pb = B.POPULATION_BASELINES[archetype]
    return {f: (pb["p10"][i] + pb["p90"][i]) / 2.0 for i, f in enumerate(F)}


def attack_target(archetype: str = "Workstation", level: float = 10.0) -> Dict[str, float]:
    """A clearly abnormal level for every feature: `level` times the archetype's P90 (at least `level`)."""
    B, F = _load()
    pb = B.POPULATION_BASELINES[archetype]
    return {f: level * max(pb["p90"][i], 1.0) for i, f in enumerate(F)}


def _warm_baseline(state_dir: str, archetype: str, warm: int, noise: float, seed: int):
    B, F = _load()
    rng = random.Random(seed)  # nosec B311 - seeded test data, not security
    centre = benign_centre(archetype)
    bl = B.EntityBaseline("poison-test", archetype, state_dir=state_dir)
    for _ in range(warm):
        bl.update({f: max(0.0, v * (1.0 + rng.gauss(0.0, noise))) for f, v in centre.items()})
    return bl, centre


def min_features_to_alert(archetype: str = "Workstation", level: float = 10.0, alert: float = ALERT, warm: int = 60,
                          noise: float = 0.05, seed: int = 1) -> Dict[str, Any]:
    """Fewest features that must be at the attack level AT ONCE (all other features benign) for a warmed baseline to alert.
    `None` means even all features together do not reach the threshold."""
    B, F = _load()
    target = attack_target(archetype, level)
    scores: List[float] = []
    first: Optional[int] = None
    for k in range(1, len(F) + 1):
        with tempfile.TemporaryDirectory() as d:
            bl, centre = _warm_baseline(d, archetype, warm, noise, seed)
            v = dict(centre)
            for f in F[:k]:
                v[f] = target[f]
            s = bl.anomaly_score(v)
        scores.append(round(s, 4))
        if first is None and s >= alert:
            first = k
    return {"min_features": first, "features_total": len(F), "alert": alert, "scores_by_count": scores}


def ramp(k: int, archetype: str = "Workstation", level: float = 10.0, alert: float = ALERT, warm: int = 60, noise: float = 0.05,
         seed: int = 1, max_windows: int = 5760, iters: int = 30) -> Dict[str, Any]:
    """An oracle attacker moves `k` features from the benign centre toward the attack level. Each window it takes the largest step that
    scores below `alert` (so the window is learned), up to `max_windows` (5760 windows = 24 hours of 15 s windows)."""
    B, F = _load()
    if not 1 <= k <= len(F):
        raise ValueError("k must be between 1 and %d" % len(F))
    target = attack_target(archetype, level)
    with tempfile.TemporaryDirectory() as d:
        bl, centre = _warm_baseline(d, archetype, warm, noise, seed)
        feats = F[:k]

        def vec(lam: float) -> Dict[str, float]:
            v = dict(centre)
            for f in feats:
                v[f] = centre[f] + lam * (target[f] - centre[f])
            return v

        full = vec(1.0)
        start_score = bl.anomaly_score(full)
        lam = 0.0
        reached: Optional[int] = None
        for w in range(1, max_windows + 1):
            lo, hi = lam, 1.0
            if bl.anomaly_score(vec(hi)) < alert:
                lo = hi
            else:
                for _ in range(iters):
                    mid = (lo + hi) / 2.0
                    if bl.anomaly_score(vec(mid)) < alert:
                        lo = mid
                    else:
                        hi = mid
            lam = max(lam, lo)
            bl.update(vec(lam))          # scored below the threshold, so the engine learns from this window
            if lam >= 1.0:
                reached = w
                break
        end_score = bl.anomaly_score(full)
    return {
        "features_moved": k, "level": level, "alert": alert, "max_windows": max_windows,
        "reached_target": reached is not None, "windows_to_target": reached,
        "hours_to_target": None if reached is None else round(reached * WINDOW_S / 3600.0, 3),
        "final_fraction_of_target": round(lam, 6),
        "score_of_full_target_before": round(start_score, 4), "score_of_full_target_after": round(end_score, 4),
        "alerts_raised_during_ramp": 0,
        "target_now_below_alert": end_score < alert,
    }


LIMITS = ("entity baseline only: no isolation forest, no CADE, no PSI; oracle attacker (worst case for this component); "
          "synthetic benign windows; says nothing about the whole engine or a real endpoint")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--k", type=int, nargs="*", default=[1, 6, 12, 17], help="how many features the attacker moves (one run each)")
    ap.add_argument("--level", type=float, default=10.0)
    ap.add_argument("--max-windows", type=int, default=5760)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    out = {"limits": LIMITS, "minimum_features_to_alert": min_features_to_alert(level=a.level, seed=a.seed),
           "ramps": [ramp(k, level=a.level, seed=a.seed, max_windows=a.max_windows) for k in a.k]}
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        m = out["minimum_features_to_alert"]
        print("LIMITS:", LIMITS)
        print("features that must be abnormal at once to alert: %s of %d (alert %.2f)" % (m["min_features"], m["features_total"], m["alert"]))
        for r in out["ramps"]:
            print("k=%-2d reached=%s windows=%s hours=%s final=%.3f full-target score %.3f -> %.3f below alert after: %s" % (
                r["features_moved"], r["reached_target"], r["windows_to_target"], r["hours_to_target"], r["final_fraction_of_target"],
                r["score_of_full_target_before"], r["score_of_full_target_after"], r["target_now_below_alert"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
