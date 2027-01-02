"""Loss accounting (M4.4-E): parse the agents' `telemetry_loss` records and keep a ledger. Offline, pure.

Counter meaning (CODE-DERIVED agent/rust/src/lossreport.rs, windows-agent/src/loss_report.h):
  Linux   ring_critical, ring_standard  kernel ring overflow (events LOST before the agent read them)
          channel_standard              in-agent standard channel full (events LOST)
          critical_waits                PRESSURE, not loss: the critical channel was full and the reader waited
  Windows events_lost, rt_buffers_lost  ETW session losses (LOST); queue_dropped  process queue drops (LOST)
A report is sent only when something was lost, so silence is NOT proof of no loss: it is also what a dead agent or broken delivery looks like."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

LOST = {"linux": ("ring_critical", "ring_standard", "channel_standard"), "windows": ("events_lost", "rt_buffers_lost", "queue_dropped")}
PRESSURE = {"linux": ("critical_waits",), "windows": ()}
_KV = re.compile(r"([a-z_]+)=(\d+)")


@dataclass(frozen=True)
class LossReport:
    platform: str
    new: Dict[str, int]                 # loss since the previous report
    totals: Dict[str, Optional[int]]    # agent-side totals since the agent started (None = not reported)
    interval_s: Optional[int]
    source: str                         # "fields" or "cmdline_text"; the stored table keeps only the text (found live 25 Dec 2026)


def _ints(d: Mapping, names: Iterable[str], suffix: str = "") -> Dict[str, Optional[int]]:
    out = {}
    for n in names:
        v = d.get(n + suffix)
        out[n] = v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None
    return out


def parse(native: Mapping, platform: str) -> Optional[LossReport]:
    """LossReport from a telemetry_loss record, or None when it is not one or its counters cannot be read (never guessed)."""
    if platform not in LOST or native.get("type", native.get("event_type")) != "telemetry_loss":
        return None
    names = LOST[platform] + PRESSURE[platform]
    sfx = "_total" if platform == "linux" else ""
    pre = "total_" if platform == "windows" else ""
    new = _ints(native, names)
    tot = {n: (lambda v: v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None)(native.get(pre + n + sfx)) for n in names}
    if all(v is not None for v in new.values()):
        itv = native.get("interval_s")
        return LossReport(platform, {k: int(v) for k, v in new.items()}, tot, itv if isinstance(itv, int) else None, "fields")
    text = native.get("cmdline")
    if isinstance(text, str) and text.startswith("new:") and "| totals:" in text:
        head, tail = text.split("| totals:", 1)
        hn, tn = dict(_KV.findall(head)), dict(_KV.findall(tail))
        if all(n in hn for n in names):
            m = re.search(r" in (\d+)s", head)
            return LossReport(platform, {n: int(hn[n]) for n in names}, {n: (int(tn[n]) if n in tn else None) for n in names},
                              int(m.group(1)) if m else None, "cmdline_text")
    return None


@dataclass
class Ledger:
    """Per endpoint and per boot or collector run. Sums what was REPORTED lost; it cannot see loss that was never reported."""
    platform: str
    reports: int = 0
    lost: Dict[str, int] = field(default_factory=dict)
    pressure: Dict[str, int] = field(default_factory=dict)
    inconsistent_totals: List[str] = field(default_factory=list)
    _last_totals: Dict[str, int] = field(default_factory=dict)

    def add(self, r: LossReport) -> None:
        if r.platform != self.platform:
            raise ValueError("platform mismatch")
        self.reports += 1
        for n, v in r.new.items():
            bucket = self.lost if n in LOST[self.platform] else self.pressure
            bucket[n] = bucket.get(n, 0) + v
            t = r.totals.get(n)
            if t is not None:
                prev = self._last_totals.get(n)
                # the agent's running total must not fall; a fall means a restart (new ledger) or a bad record, and is recorded, not hidden
                if prev is not None and t < prev:
                    self.inconsistent_totals.append(n)
                self._last_totals[n] = t

    @property
    def total_lost(self) -> int:
        return sum(self.lost.values())

    def status(self, seconds_since_last_event: Optional[float], silence_limit_s: float) -> str:
        """LOSS_REPORTED, UNKNOWN (no evidence the sensor is alive, so silence proves nothing) or NO_LOSS_REPORTED_WHILE_ALIVE.
        The last is NOT "no loss": it means no loss was reported while events were still arriving."""
        if self.total_lost > 0:
            return "LOSS_REPORTED"
        if seconds_since_last_event is None or seconds_since_last_event > silence_limit_s:
            return "UNKNOWN"
        return "NO_LOSS_REPORTED_WHILE_ALIVE"


def sequence_gaps(sequences: Iterable[int]) -> Tuple[int, int, int]:
    """(distinct received, missing inside the range, duplicates) for one boot's monotonic_sequence values. DELIVERY evidence only:
    whether a kernel-ring or ETW loss leaves a gap here is UNVERIFIED (sequences may be assigned after those loss points)."""
    seq = list(sequences)
    if not seq:
        return (0, 0, 0)
    distinct = set(seq)
    return (len(distinct), (max(distinct) - min(distinct) + 1) - len(distinct), len(seq) - len(distinct))


def gap_profile(points: Iterable[Tuple[int, Optional[float]]], *, min_restart_jump: int = 100_000, floor_tolerance_s: float = 120.0) -> Dict[str, int]:
    """Split the holes in one boot's sequence numbers into 'restart jumps' and 'unexplained'. `points` are (monotonic_sequence, received_epoch_s or None).

    Why: the Linux agent starts its sequence at the current time in microseconds every time it opens its outbox (agent/rust/src/grpc_transport.rs,
    agent/sender/src/outbox.rs: CODE-DERIVED), so restarting the agent inside one boot skips ahead by about the elapsed microseconds. Owner data,
    2 Jan 2027 (vm-test): 5 of 6 runs have one hole of 80 to 89 million and are otherwise complete, so the plain 'missing in range' figure reads a restart as
    massive loss. A hole counts as a RESTART JUMP only when BOTH hold: it is at least `min_restart_jump` numbers (policy, default 0.1 s of microseconds),
    and the first sequence after it, read as microseconds since 1970, is within `floor_tolerance_s` of the time that row was received (right after a restart
    the sequence equals the time; later it lags, because it grows by one per event, not per microsecond). Everything else is UNEXPLAINED and is never
    hidden: a restart jump explains the numbers, not whether events were lost around the restart. Without a received time a hole is UNEXPLAINED.
    Duplicates are counted, not treated as holes. Returns plain integers so results can be summed over boots."""
    if min_restart_jump < 1 or floor_tolerance_s < 0:
        raise ValueError("bad policy")
    pts = sorted(p for p in points)
    out = {"rows": len(pts), "duplicates": 0, "holes": 0, "missing_total": 0, "restart_jumps": 0, "missing_in_restart_jumps": 0,
           "unexplained_holes": 0, "unexplained_missing": 0, "largest_unexplained": 0}
    for (a, _), (b, tb) in zip(pts, pts[1:]):
        if b == a:
            out["duplicates"] += 1
            continue
        hole = b - a - 1
        if hole <= 0:
            continue
        out["holes"] += 1
        out["missing_total"] += hole
        if hole >= min_restart_jump and isinstance(tb, (int, float)) and not isinstance(tb, bool) and abs(b / 1e6 - tb) <= floor_tolerance_s:
            out["restart_jumps"] += 1
            out["missing_in_restart_jumps"] += hole
        else:
            out["unexplained_holes"] += 1
            out["unexplained_missing"] += hole
            out["largest_unexplained"] = max(out["largest_unexplained"], hole)
    return out
