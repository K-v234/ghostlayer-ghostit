"""Candidate values for ONE entity window, from native Linux event names. Counting only: no event is edited. The extension rule and the sensitive-extension list are read from the
live extractor's own file (passed in as `v1`), so the candidate and the live feature can never use different lists."""
from __future__ import annotations

from . import vocab as V


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def path_of(e):
    p = e.get("path") or e.get("file") or ""
    return p if isinstance(p, str) else str(p)


def plen(p):
    return len(p.encode("utf-8", "replace"))


class WindowCounts:
    """Raw counts inside one entity window. `values()` turns them into the candidate numbers; raw counts are kept so every value can be traced to events."""

    RAW = ("write_path", "write_nopath", "rename", "rename_path", "unlink", "entropy_exact", "entropy_other", "ext_events", "at_limit",
           "v1_write_like", "v1_lolbin_exec", "v1_entropy_open")

    def __init__(self, v1):
        self.v1 = v1
        self.exts = set()
        for k in self.RAW:
            setattr(self, k, 0)

    def _ext_path(self, p):
        self.ext_events += 1
        if plen(p) >= V.PATH_LIMIT:
            self.at_limit += 1
        ext = self.v1.FeatureWindow._ext(p)
        if ext in self.v1.SENSITIVE_EXTENSIONS:
            self.exts.add(ext)

    def observe(self, e):
        t = e.get("type", "")
        p = path_of(e)
        if t == V.WRITE:
            if p:
                self.write_path += 1
                self._ext_path(p)
            else:
                self.write_nopath += 1
        elif t == V.RENAME:
            self.rename += 1
            if p:
                self.rename_path += 1
                self._ext_path(p)
        elif t == V.UNLINK:
            self.unlink += 1
        elif t == V.ENTROPY:
            if p in V.ENTROPY_PATHS:
                self.entropy_exact += 1
            else:
                self.entropy_other += 1
        # what the LIVE feature file_write_rate is built from, so its non-write share can be reported
        if t in self.v1.WRITE_TYPES or (t == "open" and _int(e.get("flags", 0)) & 0x3):
            self.v1_write_like += 1
        if t in self.v1.EXEC_TYPES and self.v1._is_lolbin(p):
            self.v1_lolbin_exec += 1
        if t == "open" and p in V.ENTROPY_PATHS:
            self.v1_entropy_open += 1

    def values(self, window_s=V.WINDOW_S):
        per_min = window_s / 60.0
        per_hr = window_s / 3600.0
        return {
            "m43_write_rate": self.write_path / per_min,
            "m43_write_unresolved_rate": self.write_nopath / per_min,
            "m43_rename_rate": self.rename / per_min,
            "m43_unlink_rate": self.unlink / per_min,
            "m43_unique_ext_writes": float(len(self.exts)),
            "m43_ext_ratio": float(len(self.exts)) / max(self.ext_events, 1),
            "m43_entropy_open_rate": self.entropy_exact / per_hr,
        }

    def raw(self):
        return {k: getattr(self, k) for k in self.RAW}
