"""Per-event probes: for each feature, did this event APPLY to it (an accepted event type), was it USABLE (the field the extractor needs is really there), and was a path at
the agent's length limit. Counting only; nothing here changes what the extractor computes."""
from __future__ import annotations

import os
from collections import Counter

from . import vocab as V

ENTROPY_PATHS = ("/dev/urandom", "/dev/random")


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def _path(e):
    p = e.get("path") or e.get("file") or ""
    return p if isinstance(p, str) else str(p)


def _plen(p):
    return len(p.encode("utf-8", "replace"))


def _plain_leaf(p):
    """The extractor matches the LAST path segment (backslashes read as slashes). It can only match if that segment is a plain token: a command line such as
    `"C:\\x\\a.exe" --flag 1` ends in `a.exe" --flag 1`, which is never a LOLBin name."""
    leaf = p.replace("\\", "/").rsplit("/", 1)[-1]
    return bool(leaf) and not any(c.isspace() or c == '"' for c in leaf)


def _write_like(e, v1):
    """The extractor's own test for a write: a file_write event, or an open whose flags carry O_WRONLY or O_RDWR."""
    t = e.get("type", "")
    if t in v1.WRITE_TYPES:
        return True, "file_write"
    if t == "open" and _int(e.get("flags", 0)) & 0x3:
        return True, "open_write_flags"
    return False, ""


class Tally:
    """Counts for ONE platform's event stream. Fields per feature: applies, usable, pathdep (path-dependent usable events), at_limit, ext, comp (what feeds it)."""

    def __init__(self, platform, v1):
        if platform not in V.PLATFORMS:
            raise ValueError("platform must be one of %s" % (V.PLATFORMS,))
        self.platform, self.v1 = platform, v1
        self.n = 0
        self.types = Counter()
        self.f = {n: dict(applies=0, usable=0, pathdep=0, at_limit=0, ext=0, comp=Counter()) for n in v1.BEHAVIORAL_FEATURES}
        self.cand = {n: Counter() for n in V.CANDIDATES[platform]}
        self.shadow = dict(with_comm=0, exact=0, near_miss=0)
        self.cmdline_dup = 0
        self.open_events = 0
        self.open_flags_nonzero = 0
        self.max_path = 0

    def _hit(self, name, usable, comp=None, path=None, pathdep=False):
        r = self.f[name]
        r["applies"] += 1
        if usable:
            r["usable"] += 1
            if comp:
                r["comp"][comp] += 1
            if pathdep and path is not None:
                r["pathdep"] += 1
                if _plen(path) >= V.PATH_LIMIT:
                    r["at_limit"] += 1
                if os.path.splitext(path)[1]:
                    r["ext"] += 1

    def observe(self, e):
        v1 = self.v1
        t = e.get("type", "") or ""
        self.n += 1
        self.types[t] += 1
        p = _path(e)
        self.max_path = max(self.max_path, _plen(p)) if p else self.max_path
        for feat, (types, _lab, _note) in V.CANDIDATES[self.platform].items():
            if t in types:
                self.cand[feat][t] += 1
        if t in v1.EXEC_TYPES:
            pid, ppid = _int(e.get("pid", 0)), _int(e.get("ppid", e.get("parent_pid", 0)))
            self._hit("proc_spawn_rate", True)
            self._hit("proc_spawn_diversity", bool(pid and ppid))
            clean = _plain_leaf(p)
            self._hit("lolbin_access_ct", clean, "lolbin_match" if (clean and v1._is_lolbin(p)) else "image_other")
            if p and e.get("args") and p == e.get("args"):
                self.cmdline_dup += 1
            if v1._is_lolbin(p):
                self.f["file_write_rate"]["comp"]["lolbin_exec_component"] += 1      # the extractor adds LOLBin launches to the write list; NOT a write
        if t in v1.CONNECT_TYPES:
            self._hit("network_conn_rate", True)
            self._hit("network_dst_diversity", bool(e.get("daddr") or e.get("path", "")))
            self._hit("network_bytes_out", True)
        wl, kind = _write_like(e, v1)
        if wl:
            self._hit("file_write_rate", True, kind)
            self._hit("file_entropy_delta", bool(p), kind, p, True)
            self._hit("unique_file_ext_writes", bool(p), kind, p, True)
        if t == "open":
            self.open_events += 1
            if _int(e.get("flags", 0)):
                self.open_flags_nonzero += 1
            if p in ENTROPY_PATHS:
                self._hit("entropy_read_rate", True, "open_urandom")
                self.f["file_write_rate"]["comp"]["entropy_open_component"] += 1     # also added to the write list by the extractor; NOT a write
        if t == "auth_failure":
            self._hit("auth_failure_rate", True)
        if t in V.PRIV_TYPES:
            self._hit("privilege_escalation_ct", True)
        if t == "mmap_exec":
            self._hit("mmap_exec_rate", True)
        if t == "mprotect":
            self._hit("mprotect_exec_rate", True)
        comm = e.get("comm", "") or ""
        if comm:
            self.shadow["with_comm"] += 1
            self._hit("shadow_delete_ct", True)
            base = comm.lower()
            base = base[:-4] if base.endswith(".exe") else base
            if comm in V.SHADOW_COMMS:
                self.shadow["exact"] += 1
            elif base in V.SHADOW_COMMS:
                self.shadow["near_miss"] += 1
