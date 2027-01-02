"""Stored-row adapter: a row of ClickHouse `ghostit.ghost_events` -> CanonicalRecord. Offline, pure function, no database access.

Why a second adapter next to linux_adapter / windows_adapter: those read what the AGENT sends; analysis, replay and audit read what STORAGE kept,
and storage differs (CODE-DERIVED db/event_shipper.py, db/ch_migrations/0002_event_identity.sql, pipeline/server_v2.py):
  * a null or absent number is written as 0 and a null string as '', so for pid, ppid, uid, start times, sequence and boot id a stored 0 / ''
    means UNKNOWN (never a declared zero);  `coalesced` is stored as at least 1 ("old files default to 1");
  * there is NO platform column, and `host` defaults to "linux" when the shipper is not given a value, so it is not trusted here: the platform
    comes from the event type's registry entry, and stays MISSING when the type exists on both platforms or is unregistered;
  * a connect's destination lives in `daddr` / `dport` (the pipeline extracts it from the path); the `file` column is not set for a connect;
  * there is no exe, user or platform-specific clock column, so those fields are NOT_COLLECTED / UNSUPPORTED, never guessed;
  * ClickHouse JSON exports 64-bit integers as strings, so numeric strings are read as numbers.
How stored data behaves in practice (DATA-DERIVED, owner-run, 2 Jan 2027): Windows rows carry boot_id and sequence but proc_start_ns = 0 on every row;
Linux rows carry all of them from 27 Nov 2026 and none of boot id / start time before 26 Nov.
Rows that are not endpoint telemetry (`detection`) raise NotTelemetry. The native row is kept untouched in native_payload."""
from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional

from . import linux_adapter as L, windows_adapter as W
from .availability import Availability as A, Field
from .record import CanonicalRecord
from .registry import BY_NATIVE, PIPELINE_ROWS

NETWORK_TYPES = frozenset(L.NETWORK_TYPES | W.NETWORK_TYPES)
EXEC_TYPES = frozenset(L.EXEC_TYPES | {"process_exec", "execve"})
_UNKNOWN_PLATFORM_LIMIT = min(L.PATH_TRUNCATION_AT, W.PATH_TRUNCATION_AT)   # unknown platform: claim truncation at the smaller limit
_INT = re.compile(r"^\d{1,20}$")


class NotTelemetry(ValueError):
    """The row is a pipeline row (for example an alert), not something an endpoint sensor observed."""


def _n(v: Any) -> Optional[int]:
    """Non-negative integer from an int or a digit string; None for anything else (bool, float, negative, junk)."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if v >= 0 else None
    if isinstance(v, str) and _INT.match(v.strip()):
        return int(v.strip())
    return None


def platform_of(native_type: str) -> Optional[str]:
    """'linux' or 'windows' when the registry says the type exists on exactly that platform, otherwise None (never guessed)."""
    e = BY_NATIVE.get(native_type)
    return e.platforms[0] if e and len(e.platforms) == 1 and e.platforms[0] in ("linux", "windows") else None


def occurrences(rec_or_row) -> int:
    """How many events a stored row stands for: `coalesced`, and 1 when it is absent, zero or not a number."""
    row = rec_or_row.native_payload if isinstance(rec_or_row, CanonicalRecord) else rec_or_row
    c = _n(row.get("coalesced")) if isinstance(row, Mapping) else None
    return c if c is not None and c >= 1 else 1


def _unknown(name: str) -> Field:
    return Field(A.MISSING, note="stored as 0 or empty: %s is unknown, because storage writes null as 0 / empty" % name)


def _pos(row, key, native=None) -> Field:
    v = _n(row.get(key))
    return Field(A.OBSERVED, v, native_name=native or key) if v else _unknown(key)


def _text(row, key, limit: int, note: str) -> Field:
    v = row.get(key)
    if not isinstance(v, str) or v == "":
        return Field(A.MISSING, note="empty in storage (empty and not collected cannot be told apart)")
    if len(v.encode("utf-8", "replace")) >= limit:
        return Field(A.TRUNCATED, v, native_name=key, note=note)
    return Field(A.OBSERVED, v, native_name=key)


def adapt_row(row: Mapping[str, Any]) -> CanonicalRecord:
    if not isinstance(row, Mapping):
        raise TypeError("stored row must be a mapping")
    et = row.get("type")
    if not isinstance(et, str) or not et:
        raise ValueError("stored row has no type")
    if et in PIPELINE_ROWS:
        raise NotTelemetry("%r rows are pipeline output, not endpoint telemetry" % et)
    plat = platform_of(et)
    path_limit = {"linux": L.PATH_TRUNCATION_AT, "windows": W.PATH_TRUNCATION_AT}.get(plat, _UNKNOWN_PLATFORM_LIMIT)
    comm_limit = W.COMM_TRUNCATION_AT          # both agents keep a 16-byte comm; claim the cut at 15 bytes
    f: Dict[str, Field] = {}

    f["native_event_type"] = Field(A.OBSERVED, et, native_name="type")
    f["source_platform"] = (Field(A.DERIVED, plat, provenance="adapter", note="from the event type in the registry; storage has no platform column")
                            if plat else Field(A.MISSING, note="type exists on both platforms or is not registered; the host column defaults to 'linux' and is not trusted"))

    eid = row.get("event_uuid")
    f["event_id"] = Field(A.OBSERVED, eid, native_name="event_uuid") if isinstance(eid, str) and eid else _unknown("event_uuid")
    boot = row.get("boot_id")
    f["boot_id"] = Field(A.OBSERVED, boot, native_name="boot_id") if isinstance(boot, str) and boot else _unknown("boot_id")
    f["monotonic_sequence"] = _pos(row, "monotonic_sequence")

    f["pid"] = _pos(row, "pid")
    f["ppid"] = Field(A.OBSERVED, _n(row.get("ppid")), native_name="ppid") if _n(row.get("ppid")) else Field(
        A.MISSING, note="0 is both 'no parent known' and a real parent 0 (kernel threads); storage cannot tell them apart")
    f["uid"] = Field(A.OBSERVED, _n(row.get("uid")), native_name="uid") if _n(row.get("uid")) else Field(
        A.MISSING, note="0 is both root and the default for unknown; storage cannot tell them apart")

    for canon, key in (("process_start_time_ns", "proc_start_ns"), ("parent_start_time_ns", "parent_start_ns")):
        v = _n(row.get(key))
        if v:
            f[canon] = Field(A.OBSERVED, v, native_name=key, note="Linux: ns since boot, pair with boot_id" if plat == "linux" else None)
        elif plat == "windows":
            f[canon] = Field(A.MISSING, note="no start time on this Windows row: older collector builds never sent one (0 on 100% of rows, 2 Jan 2027); newer builds send it when the process could be queried in time (0 on short-lived or helper processes)")
        else:
            f[canon] = _unknown(key)

    ts = _n(row.get("ts"))
    if plat == "linux":
        f["monotonic_time_ns"] = Field(A.OBSERVED, ts, native_name="ts", note="kernel monotonic clock") if ts else Field(A.MISSING)
        f["event_time_ns"] = Field(A.NOT_COLLECTED, note="stored rows keep receive time (received_at, seconds) only; not mapped here")
    elif plat == "windows":
        f["event_time_ns"] = Field(A.OBSERVED, ts, native_name="ts", note="UTC wall clock of the collector") if ts else Field(A.MISSING)
        f["monotonic_time_ns"] = Field(A.UNSUPPORTED, note="the Windows record has no monotonic clock")
    else:
        f["event_time_ns"] = Field(A.MISSING, note="platform unknown, so the clock of `ts` is unknown")
        f["monotonic_time_ns"] = Field(A.MISSING, note="platform unknown, so the clock of `ts` is unknown")

    f["comm"] = _text(row, "comm", comm_limit, "fills the 16-byte buffer; may be cut")
    f["user"] = (Field(A.UNSUPPORTED, note="the Linux agent reports a numeric uid only") if plat == "linux" else
                 Field(A.NOT_COLLECTED, note="ghost_events has no user column") if plat == "windows" else Field(A.MISSING))
    f["exe_path"] = (Field(A.NOT_COLLECTED, note="ghost_events has no executable-path column") if plat == "linux" else
                     Field(A.UNSUPPORTED, note="the Windows agent has no executable-path field") if plat == "windows" else Field(A.MISSING))

    if et in NETWORK_TYPES:
        d, p = row.get("daddr"), _n(row.get("dport"))
        f["dst_addr"] = (Field(A.OBSERVED, d, native_name="daddr", provenance="gateway", note="stored by the pipeline (Linux: parsed from the path slot, IPv4 only)")
                         if isinstance(d, str) and d else _unknown("daddr"))
        f["dst_port"] = (Field(A.OBSERVED, p, native_name="dport", provenance="gateway") if p and 0 < p <= 65535 else _unknown("dport"))
        f["path"] = Field(A.MISSING, note="a network event's destination is in dst_addr / dst_port; storage leaves `file` empty for it")
    else:
        f["dst_addr"] = Field(A.UNSUPPORTED, note="not a network event")
        f["dst_port"] = Field(A.UNSUPPORTED, note="not a network event")
        if et == "process_exec" and plat == "windows":
            f["path"] = Field(A.MISSING, note="a Windows process start carries arguments in the path slot, not a path")
        else:
            f["path"] = _text(row, "file", path_limit, "fills the agent's path buffer; may be cut")
    if et in EXEC_TYPES:
        f["cmdline"] = _text(row, "args", path_limit, "cut at the agent's path-slot limit")
    else:
        f["cmdline"] = Field(A.UNSUPPORTED, note="cmdline exists on process start events only")

    n = occurrences(row)
    if n > 1:
        f["attributes"] = Field(A.OBSERVED, {"coalesced": str(n)}, native_name="coalesced",
                                note="this row stands for %d events; count rows AND occurrences" % n)
    return CanonicalRecord(et, dict(row), f)
