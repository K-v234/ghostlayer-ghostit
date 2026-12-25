"""
Ghost IT — C2: 17-Feature Behavioral Vector Extractor

Extracts the locked 17-feature vector from a 15-second event window.
Feature set is LOCKED — do not change after first model training.

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
"""
from __future__ import annotations
import time
import logging
from dataclasses import dataclass, field
from typing import Optional
from collections import defaultdict

log = logging.getLogger(__name__)

# ------------------------------------------------------------------ #
# Locked 17-feature vector — per PRD v5.0 C2 spec                   #
# ------------------------------------------------------------------ #
BEHAVIORAL_FEATURES = [
    "proc_spawn_rate",          # processes spawned / minute
    "proc_spawn_diversity",     # unique parent-child pairs / hour
    "network_conn_rate",        # new TCP connections / minute
    "network_dst_diversity",    # unique destination IPs / hour
    "network_bytes_out",        # bytes transmitted / minute (estimated)
    "file_write_rate",          # file writes / minute
    "file_entropy_delta",       # average entropy change of written files
    "auth_failure_rate",        # auth failures / hour
    "privilege_escalation_ct",  # setuid/setgid/capset calls / hour
    "lolbin_access_ct",         # accesses to known LOLBin paths
    "mmap_exec_rate",           # mmap(PROT_EXEC) calls / hour
    "mprotect_exec_rate",       # mprotect to exec / hour
    "active_hours_deviation",   # sigma from role archetype active hours
    "session_duration_z",       # z-score vs entity baseline
    "entropy_read_rate",        # /dev/urandom reads / hour
    "unique_file_ext_writes",   # unique extensions written / hour
    "shadow_delete_ct",         # shadow copy deletion attempts
]

assert len(BEHAVIORAL_FEATURES) == 17, "Feature vector must be exactly 17"

# WI-DE-01: the feature contract. One entry per feature: where it comes from, what the number really is, how it is scaled, what it is when the
# input is missing, and where it exists. Written from the code below, not from the names; detection/behavioral/test_feature_contract.py
# checks the entries against the code and docs/production_readiness/FEATURE_CONTRACT.md is generated from this table.
# status: measured = counts what its name says | proxy = a stand-in that differs from its name | estimated = derived from other counts
#         unavailable = always 0.0, no input exists yet.   Per-hour features are the count in the 15 s window x 240 (an extrapolation).
FEATURE_CONTRACT = {
    "proc_spawn_rate": dict(status="measured", platform="linux,windows", source="events exec, process_exec", unit="events per minute",
        scaling="count / 0.25 min", missing="0.0", caveat=""),
    "proc_spawn_diversity": dict(status="measured", platform="linux,windows", source="events exec, process_exec with pid and ppid both non-zero",
        unit="distinct (ppid,pid) pairs per hour (extrapolated)", scaling="count x 240", missing="0.0",
        caveat="a pid is not a process instance: a reused pid looks like the same process (see entity key work, WI-CA-01)"),
    "network_conn_rate": dict(status="measured", platform="linux,windows", source="events connect, net_connect; a coalesced summary counts as its coalesced value (max 10000)",
        unit="connections per minute", scaling="count / 0.25 min", missing="0.0", caveat=""),
    "network_dst_diversity": dict(status="measured", platform="linux,windows", source="daddr of connect events (falls back to path)",
        unit="distinct destinations per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="destination text as sent, no normalisation"),
    "network_bytes_out": dict(status="estimated", platform="linux,windows", source="number of connect events x 1500 bytes; no agent sends byte counters",
        unit="bytes per minute (not measured)", scaling="connects x 1500 / 0.25 min", missing="0.0",
        caveat="a connection count in disguise; carries no information about data volume"),
    "file_write_rate": dict(status="proxy", platform="linux,windows",
        source="open events with write flags, file_write events, plus LOLBin exec events and /dev/urandom,/dev/random opens (all go in one list)",
        unit="events per minute", scaling="count / 0.25 min", missing="0.0",
        caveat="over-counts: LOLBin launches and entropy reads are included, so it is not purely file writes"),
    "file_entropy_delta": dict(status="proxy", platform="linux,windows", source="distinct sensitive extensions written / number of write-like events",
        unit="ratio 0..1", scaling="none", missing="0.0", caveat="NOT an entropy measure despite the name; real file entropy is computed in the ransomware lane"),
    "auth_failure_rate": dict(status="measured", platform="linux", source="event auth_failure (Linux auth-log tail in the agent)",
        unit="failures per hour (extrapolated)", scaling="count x 240", missing="0.0",
        caveat="Windows sends no such event type today, so it is always 0.0 there (not 'no failures')"),
    "privilege_escalation_ct": dict(status="measured", platform="linux", source="events setuid, setgid, capset, ptrace",
        unit="events per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="ptrace counts as escalation; Windows has no source"),
    "lolbin_access_ct": dict(status="measured", platform="linux,windows", source="exec events whose path is a listed LOLBin (full Linux path, or Windows file name)",
        unit="launches per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="shells and interpreters are on the list, so common admin work counts"),
    "mmap_exec_rate": dict(status="measured", platform="linux", source="event mmap_exec (eBPF; known JIT processes are filtered out in the agent)",
        unit="events per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="Windows has no source"),
    "mprotect_exec_rate": dict(status="proxy", platform="linux", source="event mprotect (any mprotect the agent reports, not only to executable)",
        unit="events per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="the name says 'to exec'; the event does not prove that"),
    "active_hours_deviation": dict(status="unavailable", platform="none", source="none: needs per-entity session history",
        unit="sigma", scaling="none", missing="0.0", caveat="constant 0.0; must not be used as evidence"),
    "session_duration_z": dict(status="unavailable", platform="none", source="none: needs per-entity session history",
        unit="z-score", scaling="none", missing="0.0", caveat="constant 0.0; must not be used as evidence"),
    "entropy_read_rate": dict(status="measured", platform="linux", source="open events on /dev/urandom or /dev/random",
        unit="reads per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="Windows has no source"),
    "unique_file_ext_writes": dict(status="measured", platform="linux,windows", source="distinct extensions from the SENSITIVE_EXTENSIONS list among writes",
        unit="distinct extensions per hour (extrapolated)", scaling="count x 240", missing="0.0", caveat="only listed extensions count, not all extensions"),
    "shadow_delete_ct": dict(status="proxy", platform="linux,windows", source="any event whose comm is exactly vssadmin, wmic or bcdedit",
        unit="events in the window (a count, not a rate)", scaling="none", missing="0.0",
        caveat="matches the process name only, no arguments; Windows comm carries '.exe' so it never matches there today (finding, not fixed here); any wmic use would count once it matches"),
}

# Known LOLBin paths
LOLBIN_PATHS = {
    "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc",
    "/usr/bin/netcat", "/usr/bin/socat", "/usr/bin/ncat",
    "/usr/bin/python3", "/usr/bin/python", "/usr/bin/perl",
    "/usr/bin/ruby", "/usr/bin/php", "/usr/bin/lua",
    "/usr/bin/tclsh", "/usr/bin/awk", "/usr/bin/gawk",
    "/bin/bash", "/bin/sh", "/bin/dash", "/bin/zsh",
    # Windows LOLBins (for future C9 integration)
    "certutil.exe", "mshta.exe", "regsvr32.exe",
    "rundll32.exe", "wmic.exe", "powershell.exe",
    "cmd.exe", "cscript.exe", "wscript.exe",
}

# WI-DL-07: features that are NOT measured today. They are listed so nothing presents them as real data.
#   UNAVAILABLE: always 0.0 because the input does not exist yet (needs session history).
#   ESTIMATED:   a rough stand-in (network_bytes_out = connects x 1500 bytes; the agents do not send byte counters).
UNAVAILABLE_FEATURES = frozenset({"active_hours_deviation", "session_duration_z"})
ESTIMATED_FEATURES = frozenset({"network_bytes_out"})

# event names per platform (Linux agent / Windows collector); see docs/production_readiness/EVENT_CONTRACT.md
EXEC_TYPES = ("exec", "process_exec")
CONNECT_TYPES = ("connect", "net_connect")
WRITE_TYPES = ("file_write",)          # Windows reports a write as its own event; Linux reports "open" with write flags


def _is_lolbin(path: str) -> bool:
    """Exact Linux path, or a Windows image whose file name is a known LOLBin (C:/Windows/System32/cmd.exe -> cmd.exe)."""
    if not path:
        return False
    if path in LOLBIN_PATHS:
        return True
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base.endswith(".exe") and base in LOLBIN_PATHS


SENSITIVE_EXTENSIONS = {
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pdf", ".jpg", ".jpeg", ".png", ".mp4",
    ".sql", ".db", ".sqlite", ".mdb",
    ".py", ".js", ".ts", ".java", ".cpp", ".rs",
    ".key", ".pem", ".p12", ".pfx", ".env",
}


@dataclass
class FeatureWindow:
    """
    Accumulates events over a time window and computes
    the 17-feature behavioral vector on demand.
    """
    entity_id:   str
    window_start: float = field(default_factory=time.time)
    window_sec:  float  = 15.0  # 15-second windows per spec

    # Raw counters
    _exec_events:        list[dict] = field(default_factory=list)
    _open_events:        list[dict] = field(default_factory=list)
    _connect_events:     list[dict] = field(default_factory=list)
    _privilege_events:   list[dict] = field(default_factory=list)
    _mmap_exec_ct:       int = 0
    _mprotect_exec_ct:   int = 0
    _shadow_delete_ct:   int = 0
    _unique_dst_ips:     set = field(default_factory=set)
    _unique_ext_writes:  set = field(default_factory=set)
    _parent_child_pairs: set = field(default_factory=set)
    _auth_failures:      int = 0

    def add_event(self, event: dict):
        """Add a single event to the window."""
        t = event.get("type", "")
        path = event.get("path") or event.get("file") or ""
        comm = event.get("comm", "")

        if t in EXEC_TYPES:
            self._exec_events.append(event)
            pid  = event.get("pid", 0)
            ppid = event.get("ppid", event.get("parent_pid", 0))
            if pid and ppid:
                self._parent_child_pairs.add((ppid, pid))
            if _is_lolbin(path):
                self._open_events.append({**event, "_lolbin": True})

        elif t == "open":
            flags = event.get("flags", 0)
            if flags and (flags & 0x1 or flags & 0x2):
                self._open_events.append(event)
                ext = self._ext(path)
                if ext in SENSITIVE_EXTENSIONS:
                    self._unique_ext_writes.add(ext)
            # Entropy read detection
            if path in ("/dev/urandom", "/dev/random"):
                self._open_events.append({**event, "_entropy_read": True})

        elif t in WRITE_TYPES:
            self._open_events.append(event)
            ext = self._ext(path)
            if ext in SENSITIVE_EXTENSIONS:
                self._unique_ext_writes.add(ext)

        elif t == "auth_failure":
            self._auth_failures += 1

        elif t in CONNECT_TYPES:
            # a coalesced summary stands for several identical connects: count them all (capped against a bad value)
            _w = event.get("coalesced")
            try:
                _w = min(max(int(_w), 1), 10000) if _w else 1
            except (TypeError, ValueError):
                _w = 1
            self._connect_events.extend([event] * _w)
            daddr = event.get("daddr") or event.get("path", "")
            if daddr:
                self._unique_dst_ips.add(daddr)

        elif t in ("setuid", "setgid", "capset", "ptrace"):
            self._privilege_events.append(event)

        elif t == "mmap_exec":
            self._mmap_exec_ct += 1

        elif t == "mprotect":
            self._mprotect_exec_ct += 1

        # Shadow copy deletion
        if comm in ("vssadmin", "wmic", "bcdedit"):
            self._shadow_delete_ct += 1

    def compute(self) -> dict[str, float]:
        """
        Compute the 17-feature vector for this window.
        Returns dict mapping feature name → float value.
        """
        elapsed_min = max(self.window_sec / 60.0, 1e-6)
        elapsed_hr  = max(self.window_sec / 3600.0, 1e-6)

        lolbin_ct = sum(
            1 for e in self._exec_events
            if _is_lolbin(e.get("path") or e.get("file") or "")
        )

        entropy_reads = sum(
            1 for e in self._open_events
            if e.get("_entropy_read")
        )

        return {
            "proc_spawn_rate":         len(self._exec_events) / elapsed_min,
            "proc_spawn_diversity":    len(self._parent_child_pairs) / elapsed_hr,
            "network_conn_rate":       len(self._connect_events) / elapsed_min,
            "network_dst_diversity":   len(self._unique_dst_ips) / elapsed_hr,
            "network_bytes_out":       len(self._connect_events) * 1500 / elapsed_min,
            "file_write_rate":         len(self._open_events) / elapsed_min,
            "file_entropy_delta":      float(len(self._unique_ext_writes)) / max(len(self._open_events), 1),
            "auth_failure_rate":       self._auth_failures / elapsed_hr,  # type=auth_failure events (Linux auth-log tail)
            "privilege_escalation_ct": len(self._privilege_events) / elapsed_hr,
            "lolbin_access_ct":        lolbin_ct / elapsed_hr,
            "mmap_exec_rate":          self._mmap_exec_ct / elapsed_hr,
            "mprotect_exec_rate":      self._mprotect_exec_ct / elapsed_hr,
            "active_hours_deviation":  0.0,  # Requires session history
            "session_duration_z":      0.0,  # Requires session history
            "entropy_read_rate":       entropy_reads / elapsed_hr,
            "unique_file_ext_writes":  len(self._unique_ext_writes) / elapsed_hr,
            "shadow_delete_ct":        float(self._shadow_delete_ct),
        }

    @property
    def is_expired(self) -> bool:
        return time.time() - self.window_start > self.window_sec

    @staticmethod
    def _ext(path: str) -> str:
        import os
        return os.path.splitext(path)[1].lower() if path else ""

    def to_vector(self) -> list[float]:
        """Return features as ordered list (matches BEHAVIORAL_FEATURES order)."""
        computed = self.compute()
        return [computed[f] for f in BEHAVIORAL_FEATURES]
