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
