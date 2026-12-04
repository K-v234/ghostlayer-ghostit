"""
Ghost IT - C20: Insider Threat / Bulk Exfiltration Detector
Detects mass file access: one process rapidly touching many DISTINCT files (or several sensitive ones).
Repeated access to the same file does not count (a log tailer looks nothing like a bulk copy).
Ghost Layer Technologies - CONFIDENTIAL

State per (machine, pid) is an ordered map path -> last-seen time, pruned from the front, so each event is
amortised O(1) and memory is bounded (MAX_PIDS x MAX_PATHS_PER_PID). The agent's file event types are
open/read/write; the older file_open/file_read/file_write names are still accepted.
"""
from __future__ import annotations
import logging
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class ExfiltrationAlert:
    severity:       str
    distinct_files: int
    window_sec:     int
    comm:           str
    pid:            int
    sample_files:   list


WINDOW_SEC = 60
DISTINCT_FILE_THRESHOLD = 50
SENSITIVE_FILE_THRESHOLD = 5
MAX_PIDS = 2048
MAX_PATHS_PER_PID = 2048

FILE_TYPES = frozenset({"open", "read", "write", "file_open", "file_read", "file_write"})

SENSITIVE_MARKERS = [
    "/etc/shadow", ".env", "id_rsa", "id_ed25519", ".pem",
    "passwords", "credentials", "/finance/", "/hr/", "/legal/",
    "customer", "confidential", ".sql", ".bak", ".pst", ".ost",
]


def _prune(od, cutoff):
    while od:
        first = next(iter(od))
        if od[first] < cutoff:
            del od[first]
        else:
            break


def _touch(od, path, now, cutoff):
    od[path] = now
    od.move_to_end(path)
    _prune(od, cutoff)
    while len(od) > MAX_PATHS_PER_PID:
        od.popitem(last=False)


class ExfiltrationDetector:
    def __init__(self):
        # (machine, pid) -> [all paths, sensitive paths, last alert time]
        self._state: "OrderedDict[tuple, list]" = OrderedDict()

    def _is_sensitive(self, path: str) -> bool:
        p = (path or "").lower()
        return any(marker in p for marker in SENSITIVE_MARKERS)

    def check_event(self, event: dict, now: Optional[float] = None) -> Optional[ExfiltrationAlert]:
        etype = event.get("type") or event.get("event_type") or ""
        if etype not in FILE_TYPES:
            return None
        path = event.get("file") or event.get("path") or ""
        if not path:
            return None
        pid = event.get("pid", 0)
        comm = event.get("comm", "")
        key = (event.get("machine_id") or event.get("host") or event.get("agent") or "", pid)
        now = time.time() if now is None else now
        cutoff = now - WINDOW_SEC

        st = self._state.get(key)
        if st is None:
            if len(self._state) >= MAX_PIDS:
                self._state.popitem(last=False)
            st = [OrderedDict(), OrderedDict(), float("-inf")]
            self._state[key] = st
        else:
            self._state.move_to_end(key)
        allp, sens, _last = st
        _touch(allp, path, now, cutoff)
        if self._is_sensitive(path):
            _touch(sens, path, now, cutoff)
        else:
            _prune(sens, cutoff)

        if now - st[2] < WINDOW_SEC:
            return None
        if len(sens) >= SENSITIVE_FILE_THRESHOLD:
            st[2] = now
            return ExfiltrationAlert("critical", len(allp), WINDOW_SEC, comm, pid, list(sens)[:10])
        if len(allp) >= DISTINCT_FILE_THRESHOLD:
            st[2] = now
            return ExfiltrationAlert("high", len(allp), WINDOW_SEC, comm, pid, list(allp)[-10:])
        return None
