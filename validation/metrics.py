"""Phase 7 validation metrics (offline, pure, no live imports). Everything is computed from explicit run records so a reported number can be
traced to the inputs and the code that produced it. Rules enforced here:
  * RUN-level recall: one attack run is detected or not; event counts never inflate it.
  * A run with no verdict is UNKNOWN, reported separately, never counted as a miss or a hit (missing != zero).
  * Rates that need a denominator say so: zero endpoint-days gives None, not 0.
  * Every ratio carries a Wilson interval, because small samples overclaim.
  * A result must name its baseline and must beat it by a stated margin before it is called an improvement."""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

Z95 = 1.959963984540054


def wilson(successes: int, n: int, z: float = Z95) -> Optional[Tuple[float, float]]:
    """Wilson score interval; None when n == 0 (no data is not 0%)."""
    if not (isinstance(successes, int) and isinstance(n, int)) or isinstance(successes, bool) or isinstance(n, bool):
        raise TypeError("counts must be ints")
    if n < 0 or successes < 0 or successes > n:
        raise ValueError("need 0 <= successes <= n")
    if n == 0:
        return None
    p = successes / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


@dataclass(frozen=True)
class Ratio:
    hits: int
    n: int

    @property
    def value(self) -> Optional[float]:
        return None if self.n == 0 else self.hits / self.n

    @property
    def ci95(self) -> Optional[Tuple[float, float]]:
        return wilson(self.hits, self.n)

    def as_dict(self) -> Dict[str, Any]:
        return {"hits": self.hits, "n": self.n, "value": self.value, "ci95": self.ci95}


# verdict values a run may carry
DETECTED, MISSED, UNKNOWN = "detected", "missed", "unknown"
VERDICTS = (DETECTED, MISSED, UNKNOWN)


@dataclass(frozen=True)
class AttackRun:
    run_id: str
    scenario: str
    platform: str
    verdict: str          # detected | missed | unknown
    family: str = ""      # optional grouping

    def __post_init__(self):
        if self.verdict not in VERDICTS:
            raise ValueError("verdict must be one of %s" % (VERDICTS,))
        if not self.run_id:
            raise ValueError("run_id required")


def run_recall(runs: Sequence[AttackRun]) -> Dict[str, Any]:
    """Recall over runs with a verdict. UNKNOWN runs are reported, excluded from the ratio, and make the result provisional."""
    ids = [r.run_id for r in runs]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate run_id: a run is counted once")
    known = [r for r in runs if r.verdict != UNKNOWN]
    det = sum(1 for r in known if r.verdict == DETECTED)
    unknown = len(runs) - len(known)
    out = Ratio(det, len(known)).as_dict()
    out.update({"unknown": unknown, "provisional": unknown > 0, "runs_total": len(runs)})
    return out


def recall_by(runs: Sequence[AttackRun], attr: str) -> Dict[str, Dict[str, Any]]:
    if attr not in ("scenario", "platform", "family"):
        raise ValueError("group by scenario, platform or family")
    groups: Dict[str, List[AttackRun]] = {}
    for r in runs:
        groups.setdefault(getattr(r, attr), []).append(r)
    return {k: run_recall(v) for k, v in sorted(groups.items())}


@dataclass(frozen=True)
class BenignWindow:
    endpoint_id: str
    days: float                     # observed benign endpoint-days; > 0
    false_incidents: int            # incidents raised with no attack present
    telemetry_complete: bool = True

    def __post_init__(self):
        if not (isinstance(self.days, (int, float)) and not isinstance(self.days, bool)) or self.days <= 0 or math.isnan(self.days):
            raise ValueError("days must be > 0")
        if not isinstance(self.false_incidents, int) or isinstance(self.false_incidents, bool) or self.false_incidents < 0:
            raise ValueError("false_incidents must be a non-negative int")


def false_incident_rate(windows: Sequence[BenignWindow]) -> Dict[str, Any]:
    """False incidents per endpoint-day. Windows with incomplete telemetry are excluded and counted, since a quiet window with lost
    telemetry would flatter the rate (absence of alerts is not benign)."""
    use = [w for w in windows if w.telemetry_complete]
    days = float(sum(w.days for w in use))
    fi = sum(w.false_incidents for w in use)
    rate = None if days == 0 else fi / days
    # a rate needs a Poisson interval (Wilson is for proportions), so use the exact Garwood interval
    ci = None if days == 0 else garwood(fi, days)
    return {"false_incidents": fi, "endpoint_days": days, "rate_per_endpoint_day": rate, "ci95": ci,
            "windows_excluded_incomplete_telemetry": len(windows) - len(use), "endpoints": len({w.endpoint_id for w in use})}


def garwood(k: int, exposure: float, alpha: float = 0.05) -> Tuple[float, float]:
    """Exact Poisson (Garwood) interval for a rate k / exposure, by bisection on the Poisson CDF (no scipy needed)."""
    if k < 0 or exposure <= 0:
        raise ValueError("bad arguments")

    def cdf(kk: int, lam: float) -> float:       # P(X <= kk)
        term = math.exp(-lam); tot = term
        for i in range(1, kk + 1):
            term *= lam / i; tot += term
        return min(1.0, tot)

    def solve(f, lo, hi):
        for _ in range(200):
            mid = (lo + hi) / 2
            if f(mid): hi = mid
            else: lo = mid
        return (lo + hi) / 2

    hi_bound = max(10.0, 10.0 * (k + 1))
    lower = 0.0 if k == 0 else solve(lambda lam: 1 - cdf(k - 1, lam) >= alpha / 2, 0.0, hi_bound)
    upper = solve(lambda lam: cdf(k, lam) <= alpha / 2, 0.0, hi_bound)
    return (lower / exposure, upper / exposure)


def compare(candidate: Ratio, baseline: Ratio, baseline_name: str, margin: float = 0.0) -> Dict[str, Any]:
    """A candidate is 'improved' only when its whole Wilson interval lies above the baseline's point value plus margin, and a baseline
    name is given. Otherwise the honest verdicts are 'not_shown' (interval overlaps) or 'worse'. No baseline name -> error."""
    if not baseline_name:
        raise ValueError("a comparison must name its baseline")
    if candidate.n == 0 or baseline.n == 0:
        return {"baseline": baseline_name, "verdict": "no_data"}
    lo, hi = candidate.ci95
    b = baseline.value
    if lo > b + margin:
        v = "improved"
    elif hi < b:
        v = "worse"
    else:
        v = "not_shown"
    return {"baseline": baseline_name, "candidate": candidate.value, "baseline_value": b, "margin": margin, "verdict": v}


def run_provenance(code_sha: str, config: Mapping[str, Any], inputs: Iterable[bytes]) -> Dict[str, str]:
    """Fields that make a result traceable: the code commit, a hash of the configuration, and one hash over the input files."""
    if not code_sha:
        raise ValueError("code_sha required")
    cfg = hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    h = hashlib.sha256()
    for blob in inputs:
        h.update(hashlib.sha256(blob).digest())
    return {"code_sha": code_sha, "config_sha256": cfg, "inputs_sha256": h.hexdigest()}
