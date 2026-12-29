"""Baseline guard: probation, a frozen trusted baseline, drift and slow-poisoning checks (directive layer 6, section 9).

Why: a detector that learns "normal" from what it sees can be taught that an attack is normal. Three defences, all offline and deterministic:
  1. PROBATION. A new machine is not judged until it has enough accepted windows over enough time. Until then state() is "probation" and no baseline exists
     (an empty baseline is not "everything is normal").
  2. FROZEN ANCHOR. When probation ends, the per-feature median and spread are frozen as the anchor. Windows that any detector flagged never enter it
     (observe(..., flagged=True) is refused), so an attacker's loud moments cannot become normal.
  3. CAPPED REFRESH AND ANCHOR DRIFT. The working baseline may be refreshed, but each refresh may move a feature's median by at most `max_step` spreads, and
     drift() always measures the CURRENT working baseline against the ANCHOR, which never moves without reset_anchor() (an explicit, named action). Many small
     nudges still add up to a visible finding.
A feature that was not observed (None) is skipped, never counted as 0.

Nothing here changes live scoring, thresholds or deployed models; not wired into the live path."""
from __future__ import annotations

from typing import Dict, List, Optional

try:
    from .finding import Evidence, Finding
except ImportError:      # the container runs the detection files flat
    from finding import Evidence, Finding

LIMITS = ("limits are defaults, not measured on customer data", "a legitimate change of workload looks like drift until the anchor is reset by a person")


def _median(v):
    s = sorted(v)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def _spread(v, med):
    mad = _median([abs(x - med) for x in v]) * 1.4826
    return mad if mad > 1e-9 else max(abs(med) * 0.05, 1e-6)       # floor, so a constant feature cannot make every change infinite


class _Host:
    def __init__(self):
        self.pool: List[dict] = []          # accepted probation windows
        self.first = None
        self.last = None
        self.anchor: Optional[Dict[str, tuple]] = None      # feature -> (median, spread)
        self.work: Optional[Dict[str, tuple]] = None
        self.recent: List[dict] = []
        self.refused = 0


class BaselineGuard:
    def __init__(self, min_windows=240, min_span_s=6 * 3600.0, max_step=0.25, recent_windows=60, drift_z=3.0, min_features=1):
        self.min_windows, self.min_span, self.max_step = min_windows, min_span_s, max_step
        self.recent_n, self.drift_z, self.min_features = recent_windows, drift_z, min_features
        self.h: Dict[str, _Host] = {}

    def state(self, machine: str) -> str:
        h = self.h.get(machine)
        if h is None:
            return "unknown"
        return "trusted" if h.anchor is not None else "probation"

    def observe(self, machine: str, ts: float, features: Dict[str, Optional[float]], flagged: bool = False) -> bool:
        """Offer one window. Returns True if it was accepted into the baseline material. Flagged windows and windows with no usable feature are refused."""
        h = self.h.setdefault(machine, _Host())
        clean = {k: float(v) for k, v in features.items() if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf")}
        if flagged or not clean:
            h.refused += 1
            return False
        h.first = ts if h.first is None else min(h.first, ts)
        h.last = ts if h.last is None else max(h.last, ts)
        if h.anchor is None:
            h.pool.append(clean)
            if len(h.pool) >= self.min_windows and h.last - h.first >= self.min_span:
                h.anchor = self._summ(h.pool)
                h.work = dict(h.anchor)
                h.pool = []
        else:
            h.recent.append(clean)
            h.recent = h.recent[-self.recent_n:]
        return True

    @staticmethod
    def _summ(rows) -> Dict[str, tuple]:
        out = {}
        for k in {k for r in rows for k in r}:
            v = [r[k] for r in rows if k in r]
            if len(v) >= 3:
                m = _median(v)
                out[k] = (m, _spread(v, m))
        return out

    def refresh(self, machine: str) -> Dict[str, float]:
        """Move the working baseline toward the recent clean windows, at most max_step spreads per feature per refresh. Returns the move applied per feature."""
        h = self.h.get(machine)
        if h is None or h.anchor is None or len(h.recent) < self.recent_n:
            return {}
        target = self._summ(h.recent)
        moved = {}
        for k, (tm, ts_) in target.items():
            if k not in h.work:
                continue
            wm, ws = h.work[k]
            step = max(-self.max_step * ws, min(self.max_step * ws, tm - wm))
            h.work[k] = (wm + step, ws)
            moved[k] = step
        h.recent = []
        return moved

    def drift(self, machine: str, now: float) -> List[Finding]:
        """Findings for features whose working baseline sits at least drift_z spreads from the anchor (slow poisoning or a real change of workload)."""
        h = self.h.get(machine)
        if h is None or h.anchor is None:
            return []
        hit = {}
        for k, (am, asp) in h.anchor.items():
            wm = h.work.get(k, (am, asp))[0]
            z = abs(wm - am) / asp
            if z >= self.drift_z:
                hit[k] = round(z, 2)
        if len(hit) < self.min_features:
            return []
        top = max(hit.values())
        return [Finding("baseline_drift", "v1", "machine", machine, h.first, now, float(top), "baseline_shift_z",
                        tuple(Evidence("baseline", k, {"shift_spreads": z, "anchor_median": h.anchor[k][0], "working_median": h.work[k][0]}) for k, z in sorted(hit.items())),
                        "%d feature(s) of the working baseline are %.1f or more spreads from the frozen anchor" % (len(hit), self.drift_z), flag=True, limits=LIMITS).validate()]

    def reset_anchor(self, machine: str, approver: str) -> bool:
        """Start probation again. Needs a named approver; the baseline is gone until a new probation completes."""
        if not isinstance(approver, str) or not approver.strip() or machine not in self.h:
            return False
        self.h[machine] = _Host()
        return True
