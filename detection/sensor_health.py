"""Per-machine sensor health: is telemetry still arriving, at the usual rate, without loss? (directive layer 1, section 12).

A machine that goes quiet, or whose event rate collapses, or that reports losing events, is NOT a clean machine: an attacker who kills or blinds the agent looks exactly like
a quiet host to every detector, because missing is not zero. This module turns that into a Finding naming the machine and what was observed. It is separate from
control/liveness.py, which only watches the command-channel check-in; here the signal is the telemetry stream itself.

Pure and deterministic: time is passed in, nothing reads a clock, nothing is sent, nothing is blocked. Not wired into the live path (see docs/FINDING_CONTRACT.md)."""
from __future__ import annotations

from collections import deque
from typing import Dict, List

try:
    from .finding import Evidence, Finding
except ImportError:      # the container runs the detection files flat
    from finding import Evidence, Finding

LIMITS = ("thresholds are defaults, not measured on a fleet", "a planned shutdown looks like silence until the host is marked in maintenance")


class _M:
    __slots__ = ("last", "gaps", "buckets", "lost", "first")

    def __init__(self):
        self.last = None
        self.first = None
        self.gaps = deque(maxlen=200)       # seconds between consecutive batches
        self.buckets = deque(maxlen=720)    # (bucket_start, events, lost)
        self.lost = 0


class SensorHealth:
    def __init__(self, bucket_s=60.0, min_batches=20, silence_floor_s=120.0, silence_factor=8.0, collapse_ratio=0.2, min_baseline_buckets=30,
                 recent_buckets=5, loss_limit=0.01, loss_min_events=200, maintenance=()):
        self.bucket_s, self.min_batches, self.floor, self.k = bucket_s, min_batches, silence_floor_s, silence_factor
        self.collapse, self.min_base, self.recent = collapse_ratio, min_baseline_buckets, recent_buckets
        self.loss_limit, self.loss_min = loss_limit, loss_min_events
        self.maintenance = set(maintenance)
        self.m: Dict[str, _M] = {}

    def observe(self, machine: str, ts: float, events: int, lost: int = 0) -> None:
        """One batch arrived from `machine` at `ts` with `events` events; `lost` is the number the agent itself reports it dropped (0 when it reports none)."""
        if events < 0 or lost < 0 or ts != ts:
            return
        m = self.m.setdefault(machine, _M())
        if m.last is not None and ts >= m.last:
            m.gaps.append(ts - m.last)
        if m.first is None:
            m.first = ts
        m.last = ts if m.last is None else max(m.last, ts)
        b = int(ts // self.bucket_s) * self.bucket_s
        if m.buckets and m.buckets[-1][0] == b:
            _, e, l = m.buckets.pop()
            m.buckets.append((b, e + events, l + lost))
        else:
            m.buckets.append((b, events, lost))

    def typical_gap(self, machine: str):
        g = sorted(self.m[machine].gaps) if machine in self.m else []
        return g[len(g) // 2] if len(g) >= self.min_batches else None      # None = not enough history, not 0

    def evaluate(self, now: float) -> List[Finding]:
        out: List[Finding] = []
        for name in sorted(self.m):
            if name in self.maintenance:
                continue
            m = self.m[name]
            gap = self.typical_gap(name)
            if gap is None:
                continue                            # too little history to say what normal is
            silent = now - m.last
            limit = max(self.floor, self.k * gap)
            if silent > limit:
                out.append(Finding("sensor_silence", "v1", "machine", name, m.last, now, float(silent), "silence_seconds",
                                   (Evidence("sensor", "telemetry stopped", {"last_batch": m.last, "typical_gap_s": gap, "limit_s": limit}),),
                                   "no telemetry for %.0f s; this host normally reports every %.0f s" % (silent, gap), flag=True,
                                   context={"quality": "missing_not_zero"}, limits=LIMITS).validate())
                continue                            # silent hosts need no rate or loss check
            f = self._rate(name, m, now)
            if f:
                out.append(f)
            f = self._loss(name, m, now)
            if f:
                out.append(f)
        return out

    def _rate(self, name, m, now):
        cur = int(now // self.bucket_s) * self.bucket_s
        done = [b for b in m.buckets if b[0] < cur]
        if len(done) < self.min_base + self.recent:
            return None
        base = sorted(e for _, e, _ in done[:-self.recent])
        median = base[len(base) // 2]
        if median <= 0:
            return None
        by = {b[0]: b[1] for b in done}
        recent = [by.get(cur - self.bucket_s * i, 0) for i in range(1, self.recent + 1)]   # a bucket with no batch counts as 0 events: that IS the collapse
        ratio = (sum(recent) / self.recent) / median
        if ratio >= self.collapse:
            return None
        return Finding("sensor_rate_collapse", "v1", "machine", name, cur - self.bucket_s * self.recent, cur, float(ratio), "rate_ratio",
                       (Evidence("sensor", "event rate collapsed", {"recent_per_bucket": sum(recent) / self.recent, "usual_per_bucket": median}),),
                       "event rate is %.0f%% of this host's usual" % (100 * ratio), flag=True, limits=LIMITS).validate()

    def _loss(self, name, m, now):
        cur = int(now // self.bucket_s) * self.bucket_s
        w = [b for b in m.buckets if cur - self.bucket_s * self.recent <= b[0] < cur]
        ev, lost = sum(b[1] for b in w), sum(b[2] for b in w)
        if ev + lost < self.loss_min:
            return None
        frac = lost / float(ev + lost)
        if frac <= self.loss_limit:
            return None
        return Finding("sensor_loss", "v1", "machine", name, cur - self.bucket_s * self.recent, cur, float(frac), "loss_fraction",
                       (Evidence("sensor", "agent reports dropped events", {"lost": lost, "received": ev}),),
                       "the agent reports it dropped %.1f%% of its events" % (100 * frac), flag=True, limits=LIMITS).validate()
