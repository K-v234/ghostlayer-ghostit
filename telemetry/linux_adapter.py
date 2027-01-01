"""Linux adapter (M4.4-B): agent GhostEvent JSON (agent/rust/src/events.rs) -> CanonicalRecord. Offline, pure function.

Rules come from the agent source (CODE-DERIVED). Nothing is filled with a default: an absent key is MISSING, NOT_COLLECTED or
UNSUPPORTED according to why it is absent, and a zero is OBSERVED_ZERO only when the producer actually sent it."""
from __future__ import annotations

import re
from typing import Any, Dict, Mapping

from .availability import Availability as A, Field
from .record import CanonicalRecord

PATH_BUFFER = 64                 # RawGhostEvent.path is [u8; 64]; a terminating NUL leaves at most 63 characters
PATH_TRUNCATION_AT = PATH_BUFFER - 1
EXEC_TYPES = frozenset({"exec"})
NETWORK_TYPES = frozenset({"connect", "tcp_connect"})
_DEST = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")


def _num(name, value, native_name, note=None):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return Field(A.MISSING, note="present but not a non-negative integer: value not trusted")
    if value == 0:
        return Field(A.OBSERVED_ZERO, 0, native_name=native_name, note=note)
    return Field(A.OBSERVED, value, native_name=native_name, note=note)


def _text(value, native_name, note=None):
    if not isinstance(value, str):
        return Field(A.MISSING)
    if value == "":
        return Field(A.OBSERVED_ZERO, "", native_name=native_name, note=note)
    return Field(A.OBSERVED, value, native_name=native_name, note=note)


def adapt(native: Mapping[str, Any]) -> CanonicalRecord:
    if not isinstance(native, Mapping):
        raise TypeError("native event must be a mapping")
    et = native.get("event_type", native.get("type"))
    if not isinstance(et, str) or not et:
        raise ValueError("native event has no event_type")
    f: Dict[str, Field] = {}

    f["native_event_type"] = Field(A.OBSERVED, et, native_name="event_type")
    f["source_platform"] = Field(A.OBSERVED, "linux", provenance="adapter")
    for canon, key in (("pid", "pid"), ("ppid", "ppid"), ("uid", "uid")):
        f[canon] = _num(canon, native[key], key) if key in native else Field(A.MISSING)
    # the agent writes 0 for "unknown" start times (events.rs: "0 = unknown"), so 0 is MISSING here, not a real start time
    for canon, key in (("process_start_time_ns", "start_time_ns"), ("parent_start_time_ns", "parent_start_time_ns")):
        v = native.get(key)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            f[canon] = Field(A.OBSERVED, v, native_name=key, note="ns since boot; pair with boot_id")
        else:
            f[canon] = Field(A.MISSING, note="agent sends 0 for unknown (events.rs), or key absent")
    ts = native.get("ts")
    f["monotonic_time_ns"] = (Field(A.OBSERVED, ts, native_name="ts") if isinstance(ts, int) and not isinstance(ts, bool) and ts > 0
                              else Field(A.MISSING))
    # wall-clock time is not in the agent record; it is added by the sender (receive time), so the adapter cannot supply it
    f["event_time_ns"] = Field(A.NOT_COLLECTED, note="not in the agent record; the sender supplies receive time")
    f["comm"] = _text(native.get("comm"), "comm")
    f["user"] = Field(A.UNSUPPORTED, note="the Linux agent reports a numeric uid only")

    exe = native.get("exe")
    f["exe_path"] = (_text(exe, "exe") if exe is not None else
                     Field(A.NOT_COLLECTED, note="agent resolves exe only when the task name is all digits (events.rs)"))

    if "cmdline" in native and native["cmdline"] is not None:
        f["cmdline"] = _text(native["cmdline"], "cmdline", note="redacted arguments after the program name (exec only)")
    elif et in EXEC_TYPES:
        f["cmdline"] = Field(A.NOT_COLLECTED, note="optional exec-argv capture did not see this exec")
    else:
        f["cmdline"] = Field(A.UNSUPPORTED, note="cmdline exists on exec events only")

    path = native.get("path")
    if isinstance(path, str) and path:
        f["path"] = (Field(A.TRUNCATED, path, native_name="path", note="fills the 64-byte kernel buffer; may be cut")
                     if len(path.encode("utf-8", "replace")) >= PATH_TRUNCATION_AT else Field(A.OBSERVED, path, native_name="path"))
    else:
        f["path"] = Field(A.MISSING)
    addr = port = None
    if et in NETWORK_TYPES and isinstance(path, str):
        m = _DEST.match(path)
        if m and 0 < int(m.group(2)) <= 65535 and all(int(o) <= 255 for o in m.group(1).split(".")):
            addr, port = m.group(1), int(m.group(2))
    if et in NETWORK_TYPES:
        f["dst_addr"] = (Field(A.OBSERVED, addr, provenance="adapter", native_name="path", note="parsed from the path slot (IPv4 only)")
                         if addr else Field(A.MISSING, note="no IPv4 destination in path (AF_UNIX/AF_INET6 or stale buffer)"))
        f["dst_port"] = (Field(A.OBSERVED, port, provenance="adapter", native_name="path") if port else Field(A.MISSING))
    else:
        f["dst_addr"] = Field(A.UNSUPPORTED, note="not a network event")
        f["dst_port"] = Field(A.UNSUPPORTED, note="not a network event")
    return CanonicalRecord(et, dict(native), f)  # the record refuses any field not in the contract

