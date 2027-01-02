"""Windows adapter (M4.4-C): windows-agent JSON (windows-agent/src/event_serializer.cpp) -> CanonicalRecord. Offline, pure function.

No Windows agent, audit-policy or producer change, and nothing is run on a Windows machine: the rules are CODE-DERIVED from the
agent source. The native struct is zero-initialised (ghost_event_init memsets it), so a 0 in pid, ppid, tid or uid cannot be told
from "not set": it is MISSING here, never a declared zero."""
from __future__ import annotations

from typing import Any, Dict, Mapping

from .availability import Availability as A, Field
from .record import CanonicalRecord

PATH_BUFFER = 56                      # ghost_event_t.path[56]; the agent says "the 55-byte limit"
PATH_TRUNCATION_AT = PATH_BUFFER - 1
COMM_BUFFER = 16                      # ghost_event_t.comm[16]
COMM_TRUNCATION_AT = COMM_BUFFER - 1
NETWORK_TYPES = frozenset({"net_connect", "net_listen"})


def _id(key, native):
    v = native.get(key)
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        return Field(A.MISSING, note="absent or invalid")
    if v == 0:
        return Field(A.MISSING, note="0 is the zero-initialised default of the native struct; not distinguishable from unset")
    return Field(A.OBSERVED, v, native_name=key)


def adapt(native: Mapping[str, Any]) -> CanonicalRecord:
    if not isinstance(native, Mapping):
        raise TypeError("native event must be a mapping")
    et = native.get("type", native.get("event_type"))
    if not isinstance(et, str) or not et:
        raise ValueError("native event has no type")
    f: Dict[str, Field] = {}
    f["native_event_type"] = Field(A.OBSERVED, et, native_name="type")
    f["source_platform"] = Field(A.OBSERVED, "windows", provenance="adapter")
    for canon, key in (("pid", "pid"), ("ppid", "ppid"), ("uid", "uid")):
        f[canon] = _id(key, native)

    ts = native.get("ts")
    f["event_time_ns"] = (Field(A.OBSERVED, ts, native_name="ts", note="UTC wall clock (GetSystemTimePreciseAsFileTime) when the collector built the record")
                          if isinstance(ts, int) and not isinstance(ts, bool) and ts > 0 else Field(A.MISSING))
    f["monotonic_time_ns"] = Field(A.UNSUPPORTED, note="the Windows native record has no monotonic clock")
    # Process creation time (UTC wall clock ns). Newer collectors send it (start_cache.h, WI-ID-03) when it could be read and is plausible;
    # an older collector, or a process whose start could not be read, sends nothing, and the two cases cannot be told apart from the record.
    for canon, key in (("process_start_time_ns", "start_time_ns"), ("parent_start_time_ns", "parent_start_time_ns")):
        v = native.get(key)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            f[canon] = Field(A.OBSERVED, v, native_name=key, note="Windows: UTC wall clock ns (GetProcessTimes); there is no boot id on Windows")
        else:
            f[canon] = Field(A.UNSUPPORTED, note="not in this Windows record (older collector, or the start time could not be read)")

    comm = native.get("comm")
    if isinstance(comm, str) and comm:
        f["comm"] = (Field(A.TRUNCATED, comm, native_name="comm", note="fills the 16-byte buffer; may be cut")
                     if len(comm.encode("utf-8", "replace")) >= COMM_TRUNCATION_AT else Field(A.OBSERVED, comm, native_name="comm"))
    else:
        f["comm"] = Field(A.MISSING)
    user = native.get("user")
    f["user"] = (Field(A.OBSERVED, user, native_name="user", note="from the account cache, sent only when uid != 0")
                 if isinstance(user, str) and user else Field(A.MISSING, note="sent only when uid != 0 and the account cache had the process"))
    f["exe_path"] = Field(A.UNSUPPORTED, note="the Windows agent has no executable-path field (process_exec path-slot content is UNVERIFIED, audit U3)")

    path = native.get("path")
    cmdline = native.get("cmdline")
    if et == "process_exec":
        # for a process start the path slot carries the arguments when they were read (serializer LC-05), so it is not a path
        f["path"] = Field(A.MISSING, note="process_exec path slot carries arguments, not a path")
        if isinstance(cmdline, str) and cmdline:
            f["cmdline"] = (Field(A.TRUNCATED, cmdline, native_name="cmdline", note="cut at the 55-byte path limit")
                            if len(cmdline.encode("utf-8", "replace")) >= PATH_TRUNCATION_AT else Field(A.OBSERVED, cmdline, native_name="cmdline"))
        else:
            f["cmdline"] = Field(A.NOT_COLLECTED, note="arguments were not read for this process start")
    else:
        f["cmdline"] = Field(A.UNSUPPORTED, note="cmdline exists on process_exec only")
        if isinstance(path, str) and path:
            f["path"] = (Field(A.TRUNCATED, path, native_name="path", note="fills the 56-byte buffer; may be cut")
                         if len(path.encode("utf-8", "replace")) >= PATH_TRUNCATION_AT else Field(A.OBSERVED, path, native_name="path"))
        else:
            f["path"] = Field(A.MISSING)

    if et in NETWORK_TYPES:
        d, p = native.get("daddr"), native.get("dport")
        f["dst_addr"] = Field(A.OBSERVED, d, native_name="daddr") if isinstance(d, str) and d else Field(A.MISSING)
        f["dst_port"] = (Field(A.OBSERVED, p, native_name="dport") if isinstance(p, int) and not isinstance(p, bool) and 0 < p <= 65535
                         else Field(A.MISSING, note="dport is omitted by the agent when 0"))
    else:
        f["dst_addr"] = Field(A.UNSUPPORTED, note="not a network event")
        f["dst_port"] = Field(A.UNSUPPORTED, note="not a network event")
    return CanonicalRecord(et, dict(native), f)
