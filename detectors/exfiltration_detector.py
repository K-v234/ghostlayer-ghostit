"""
Ghost IT - C20: Insider Threat / Bulk Exfiltration Detector
Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.

Two signals from agent file events (open/read/write; file_* names also accepted):
  * SENSITIVE: a process touching several distinct sensitive files (keys, credentials, .env, shadow...)
    inside the window -> critical alert. Always on.
  * BULK: a process touching many distinct non-system files inside the window. File events alone cannot
    tell a backup, build or find/tar run from data staging, so this is OFF unless GHOST_EXFIL_BULK=1 and
    its threshold is high (GHOST_EXFIL_MIN_FILES, default 300).
System paths and infrastructure processes (docker, systemd...) are excluded; alerts are rate-limited per
process AND per (machine, process name) so a tool that forks many workers raises one alert, not one each.
State per (machine, pid) is an ordered map with amortised O(1) pruning and fixed caps.
"""
from __future__ import annotations
import logging
import os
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
SENSITIVE_FILE_THRESHOLD = 5
DEFAULT_MIN_FILES = 300
MAX_PIDS = 2048
MAX_PATHS_PER_PID = 2048

FILE_TYPES = frozenset({"open", "read", "write", "file_open", "file_read", "file_write"})

SENSITIVE_MARKERS = [
    "/etc/shadow", ".env", "id_rsa", "id_ed25519", ".pem",
    "passwords", "credentials", "/finance/", "/hr/", "/legal/",
    "customer", "confidential", ".sql", ".bak", ".pst", ".ost",
]
import re as _re

# A .pem is only a secret when its name says key/priv/secret: public CA certificates are not.
_KEYISH = _re.compile(r"(^|[^a-z])(key|priv|secret)")

SYSTEM_PREFIXES = ("/proc/", "/sys/", "/dev/", "/run/", "/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/",
                   "/etc/", "/boot/", "/snap/", "/var/lib/docker/", "/var/lib/containerd/",
                   "/var/lib/dpkg/", "/var/cache/")
INFRA_COMMS = frozenset({"dockerd", "containerd", "containerd-shim", "runc", "systemd", "systemd-journal",
                         "systemd-udevd", "snapd", "dbus-daemon", "redpanda", "clickhouse-serv", "postgres",
                         "prometheus", "grafana"})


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
    def __init__(self, bulk_alert: Optional[bool] = None, min_files: Optional[int] = None, ignore_comms=None):
        self._bulk = (os.environ.get("GHOST_EXFIL_BULK", "0") == "1") if bulk_alert is None else bulk_alert
        self._min_files = int(os.environ.get("GHOST_EXFIL_MIN_FILES", str(DEFAULT_MIN_FILES))) if min_files is None else min_files
        extra = {c.strip() for c in os.environ.get("GHOST_EXFIL_IGNORE_COMM", "").split(",") if c.strip()}
        self._ignore = set(INFRA_COMMS) | extra | set(ignore_comms or ())
        self._state: "OrderedDict[tuple, list]" = OrderedDict()   # (machine, pid) -> [paths, sensitive, last alert]
        self._comm_last: "OrderedDict[tuple, float]" = OrderedDict()

    @staticmethod
    def _is_system(path: str) -> bool:
        return path.startswith(SYSTEM_PREFIXES)

    def _is_sensitive(self, path: str) -> bool:
        if path.startswith("/etc/shadow"):
            return True
        if self._is_system(path):
            return False
        p = path.lower()
        base = p.rsplit("/", 1)[-1]
        for marker in SENSITIVE_MARKERS:
            if marker in p:
                if marker == ".pem" and not _KEYISH.search(base):
                    continue
                return True
        return False

    def check_event(self, event: dict, now: Optional[float] = None) -> Optional[ExfiltrationAlert]:
        etype = event.get("type") or event.get("event_type") or ""
        if etype not in FILE_TYPES:
            return None
        path = event.get("file") or event.get("path") or ""
        comm = event.get("comm", "")
        if not path or comm in self._ignore:
            return None
        pid = event.get("pid", 0)
        machine = event.get("machine_id") or event.get("host") or event.get("agent") or ""
        key = (machine, pid)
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
        allp, sens, _ = st
        if self._is_system(path):
            _prune(allp, cutoff)
        else:
            _touch(allp, path, now, cutoff)
        if self._is_sensitive(path):
            _touch(sens, path, now, cutoff)
        else:
            _prune(sens, cutoff)

        critical = len(sens) >= SENSITIVE_FILE_THRESHOLD
        bulk = self._bulk and len(allp) >= self._min_files
        if not (critical or bulk):
            return None
        ckey = (machine, comm)
        if now - st[2] < WINDOW_SEC or now - self._comm_last.get(ckey, float("-inf")) < WINDOW_SEC:
            return None
        st[2] = now
        self._comm_last[ckey] = now
        self._comm_last.move_to_end(ckey)
        while len(self._comm_last) > MAX_PIDS:
            self._comm_last.popitem(last=False)
        if critical:
            return ExfiltrationAlert("critical", len(allp), WINDOW_SEC, comm, pid, list(sens)[:10])
        return ExfiltrationAlert("high", len(allp), WINDOW_SEC, comm, pid, list(allp)[-10:])
