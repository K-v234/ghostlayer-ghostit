"""Semantic conformance suite (M4.4-D): the same scenarios run through both adapters. Semantic only: one machine per platform, no
parity claim. `DIFFERENCES` lists, per field, the availability the two adapters are EXPECTED to give for the matching scenario, so a
change on either side shows up as a test failure instead of drifting silently."""
from __future__ import annotations

from .availability import Availability as A

# (scenario, linux native, windows native, shared canonical type)
SCENARIOS = (
    ("process start", {"event_type": "exec", "pid": 10, "ppid": 1, "uid": 1000, "comm": "bash", "ts": 5, "start_time_ns": 7, "parent_start_time_ns": 3, "cmdline": "-c id"},
     {"type": "process_exec", "pid": 10, "ppid": 1, "uid": 1000, "comm": "bash.exe", "ts": 1_777_000_000_000_000_000, "path": "-c id", "cmdline": "-c id"}, "process_exec"),
    ("process end", {"event_type": "exit", "pid": 10, "ppid": 1, "uid": 1000, "comm": "bash", "ts": 6},
     {"type": "process_exit", "pid": 10, "ppid": 1, "uid": 1000, "comm": "bash.exe", "ts": 1_777_000_000_000_000_001}, "process_exit"),
    ("file open", {"event_type": "open", "pid": 11, "uid": 1000, "comm": "cat", "path": "/etc/hosts", "ts": 7},
     {"type": "file_open", "pid": 11, "uid": 1000, "comm": "type.exe", "path": "C:\\hosts", "ts": 1_777_000_000_000_000_002}, "file_open"),
    ("file write", {"event_type": "write", "pid": 12, "uid": 1000, "comm": "tar", "path": "/home/u/a", "ts": 8},
     {"type": "file_write", "pid": 12, "uid": 1000, "comm": "tar.exe", "path": "C:\\u\\a", "ts": 1_777_000_000_000_000_003}, "file_write"),
    ("file rename", {"event_type": "rename", "pid": 13, "uid": 1000, "comm": "mv", "path": "/home/u/b", "ts": 9},
     {"type": "file_rename", "pid": 13, "uid": 1000, "comm": "ren.exe", "path": "C:\\u\\b", "ts": 1_777_000_000_000_000_004}, "file_rename"),
    ("file delete", {"event_type": "unlink", "pid": 14, "uid": 1000, "comm": "rm", "path": "/home/u/c", "ts": 10},
     {"type": "file_delete", "pid": 14, "uid": 1000, "comm": "del.exe", "path": "C:\\u\\c", "ts": 1_777_000_000_000_000_005}, "file_delete"),
    ("network connect", {"event_type": "tcp_connect", "pid": 15, "uid": 1000, "comm": "curl", "path": "203.0.113.9:443", "ts": 11},
     {"type": "net_connect", "pid": 15, "uid": 1000, "comm": "curl.exe", "path": "203.0.113.9", "daddr": "203.0.113.9", "dport": 443, "ts": 1_777_000_000_000_000_006}, "net_connect"),
)

# fields whose availability differs between platforms for these scenarios, with the expected (linux, windows) pair
DIFFERENCES = {
    "event_time_ns": (A.NOT_COLLECTED, A.OBSERVED),
    "monotonic_time_ns": (A.OBSERVED, A.UNSUPPORTED),
    "process_start_time_ns": {"process start": (A.OBSERVED, A.UNSUPPORTED), "*": (A.MISSING, A.UNSUPPORTED)},
    "parent_start_time_ns": {"process start": (A.OBSERVED, A.UNSUPPORTED), "*": (A.MISSING, A.UNSUPPORTED)},
    "user": (A.UNSUPPORTED, A.MISSING),
    "exe_path": (A.NOT_COLLECTED, A.UNSUPPORTED),
}
