"""Which clock an event's `event_time_ns` came from (Ghost Event Contract v1, draft). Offline, pure.

The sender's mapper (agent/sender/src/mapper.rs map_event, frozen) sets `event_time_ns` from the record's `timestamp` attribute when the
producer supplies a positive number, otherwise from the time the sender took the record (outbox push time). It does not record which of the
two happened, so downstream the two look the same. This module gives that decision a name, from the same payload, without changing
the mapper or any stored field (the result is a function, like `entity`, so the v1 sidecar fixtures stay unchanged; promoting it to a
stored field would be a versioned schema step).

Evidence: CODE-DERIVED from agent/sender/src/mapper.rs (map_event, to_ns), agent/winsidecar/src/lib.rs (the sidecar renames the
collector's `ts` to `timestamp`) and agent/rust/src/events.rs (Linux `ts` is the kernel monotonic clock). Not a detection claim."""
from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Optional


class ClockSource(str, Enum):
    PRODUCER_WALL = "producer_wall"        # the producer supplied a wall-clock timestamp and the mapper used it
    SENDER_RECEIVE = "sender_receive"      # no usable producer wall time; the sender stamped its own time when it took the record
    UNKNOWN = "unknown"                    # platform not recognised: nothing is claimed


# scale thresholds exactly as agent/sender/src/mapper.rs to_ns: x > 1e17 ns, > 1e14 us, > 1e11 ms, else seconds
_SCALES = ((1e17, "ns"), (1e14, "us"), (1e11, "ms"))


@dataclass(frozen=True)
class ClockInfo:
    source: ClockSource
    scale: Optional[str]                   # "ns", "us", "ms" or "s": how the mapper will read the producer number; None when not producer
    note: str


def _positive_number(v: Any) -> Optional[float]:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    return f if math.isfinite(f) and f > 0 else None


def scale_of(x: float) -> str:
    """The unit the mapper assumes for a producer timestamp, decided only by its magnitude (so a value in the wrong unit is read in the
    wrong unit without any error)."""
    for limit, unit in _SCALES:
        if x > limit:
            return unit
    return "s"


def event_time_source(platform: str, native: Mapping[str, Any]) -> ClockInfo:
    """Name the clock behind `event_time_ns` for one native record, following the mapper's own rule."""
    if platform not in ("linux", "windows"):
        return ClockInfo(ClockSource.UNKNOWN, None, "platform not recognised; no claim")
    ts = _positive_number(native.get("timestamp"))
    via = "timestamp"
    if ts is None and platform == "windows":
        # the Windows sidecar moves the collector's `ts` (UTC wall clock) into `timestamp` before the mapper sees it
        ts = _positive_number(native.get("ts"))
        via = "ts (renamed to timestamp by the Windows sidecar)"
    if ts is not None:
        return ClockInfo(ClockSource.PRODUCER_WALL, scale_of(ts), "producer wall clock from %s, read by magnitude as %s" % (via, scale_of(ts)))
    if platform == "linux" and _positive_number(native.get("ts")) is not None:
        return ClockInfo(ClockSource.SENDER_RECEIVE, None,
                         "Linux `ts` is the kernel monotonic clock, not wall time; event_time_ns is the sender's receive time")
    return ClockInfo(ClockSource.SENDER_RECEIVE, None, "no usable producer wall time; event_time_ns is the sender's receive time")
