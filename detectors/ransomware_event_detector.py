"""
Ghost IT — C15 (event-based): mass extension-change ransomware pattern from ENDPOINT file events.

The C15 FileEntropyMonitor watches directories with inotify inside the detection container, so it cannot see endpoint
files. The agent, however, reports every write and rename. This detector works on that telemetry:

  * a rename whose DESTINATION has a known ransom extension counts as a hit;
  * a rename whose destination is a path the SAME process wrote within the window plus an appended suffix
    (doc.txt written, then renamed to doc.txt.<anything>) counts as a hit (unknown extensions are caught too).

Renames without a preceding write by the same process (logrotate, mv, package managers) do not count. One alert per
(machine, pid) per cooldown once GHOST_RANSOM_MIN_FILES distinct files were hit inside GHOST_RANSOM_WINDOW_S.
Limit: a process that renames to an unrelated random name is not covered (the rename event carries only the destination).
Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
"""
from __future__ import annotations
import os
import time
import logging
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)

WINDOW_SEC = float(os.environ.get("GHOST_RANSOM_WINDOW_S", "30"))
MIN_FILES = int(os.environ.get("GHOST_RANSOM_MIN_FILES", "25"))
COOLDOWN_SEC = 60.0
ENTROPY_APPENDED_MIN = float(os.environ.get("GHOST_RANSOM_ENTROPY_MIN", "6.5"))
ENTROPY_BENIGN_SUFFIX_MIN = float(os.environ.get("GHOST_RANSOM_ENTROPY_BENIGN_MIN", "7.5"))
MAX_KEYS = 2048
MAX_PER_KEY = 4096

RANSOM_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".cry", ".lock", ".locky", ".zepto", ".cerber",
    ".wncry", ".wnry", ".ryk", ".conti", ".lockbit", ".blackcat", ".akira", ".royal", ".hive", ".ragnar", ".babyk",
    ".djvu", ".zzzzz",
}
# Suffixes that ordinary software appends when it backs up or stages a file (editors, installers, config tools,
# backup jobs). They never count as an "appended" ransomware hit; a KNOWN ransom extension still always counts.
# Extend per site with GHOST_RANSOM_BENIGN_SUFFIXES (comma separated, e.g. ".keep,.prev").
BENIGN_APPENDED_SUFFIXES = {
    ".bak", ".old", ".orig", ".backup", ".save", ".sav", ".prev", ".previous", ".tmp", ".temp", ".swp", ".swo",
    ".part", ".partial", ".crdownload", ".download", ".dpkg-old", ".dpkg-new", ".dpkg-dist", ".rpmsave", ".rpmnew",
    ".ucf-old", ".ucf-dist", ".1", ".2", ".3", ".gz", ".xz", ".zst", ".bz2",
} | {x.strip().lower() for x in os.environ.get("GHOST_RANSOM_BENIGN_SUFFIXES", "").split(",") if x.strip()}
_WRITE = {"write", "file_write"}
_RENAME = {"rename", "file_rename"}


@dataclass
class RansomAlert:
    severity: str
    files: int
    known_extension: int
    appended_extension: int
    window_sec: int
    comm: str
    pid: int
    sample_files: list


class EventRansomwareDetector:
    def __init__(self, window_sec: Optional[float] = None, min_files: Optional[int] = None):
        self.window = float(WINDOW_SEC if window_sec is None else window_sec)
        self.min_files = int(MIN_FILES if min_files is None else min_files)
        self._written: dict = {}      # key -> {path: ts}
        self._hits: dict = {}         # key -> {dest: (ts, kind)}
        self._last_alert: dict = {}   # key -> ts
        self._seen: dict = {}         # key -> last activity
        self._calls = 0

    @staticmethod
    def _key(event: dict):
        return (event.get("machine_id") or event.get("host") or event.get("agent") or "", event.get("pid", 0))

    @staticmethod
    def _ext(path: str) -> str:
        base = path.rsplit("/", 1)[-1]
        i = base.rfind(".")
        return base[i:].lower() if i > 0 else ""

    def _evict(self, now: float) -> None:
        stale = [k for k, t in self._seen.items() if now - t > 2 * self.window]
        if len(self._seen) - len(stale) > MAX_KEYS:
            keep_sorted = sorted((t, k) for k, t in self._seen.items() if k not in set(stale))
            stale += [k for _, k in keep_sorted[: len(keep_sorted) // 4]]
        for k in stale:
            self._seen.pop(k, None); self._written.pop(k, None); self._hits.pop(k, None)
        for k in [k for k, t in self._last_alert.items() if now - t > COOLDOWN_SEC]:
            self._last_alert.pop(k, None)
        for k, w in self._written.items():
            if len(w) > MAX_PER_KEY // 2:
                self._written[k] = {p: t for p, t in w.items() if now - t <= self.window}

    def check_event(self, event: dict, now: Optional[float] = None) -> Optional[RansomAlert]:
        etype = event.get("type") or event.get("event_type") or ""
        if etype not in _WRITE and etype not in _RENAME:
            return None
        path = event.get("file") or event.get("path") or ""
        if not path:
            return None
        path = path.replace("\\", "/")   # Windows agents report backslash paths
        now = time.time() if now is None else now
        key = self._key(event)
        self._seen[key] = now
        self._calls += 1
        if self._calls % 1000 == 0:
            self._evict(now)

        if etype in _WRITE:
            w = self._written.setdefault(key, {})
            w[path] = now
            if len(w) > MAX_PER_KEY:
                live = {p: t for p, t in w.items() if now - t <= self.window}
                if len(live) > MAX_PER_KEY // 2:
                    live = dict(sorted(live.items(), key=lambda kv: kv[1])[len(live) // 2:])
                self._written[key] = live
            return None

        kind = None
        ent = event.get("entropy")
        ent = float(ent) if isinstance(ent, (int, float)) and not isinstance(ent, bool) else None
        if self._ext(path) in RANSOM_EXTENSIONS:
            kind = "known"
        else:
            i, slash = path.rfind("."), path.rfind("/")
            if i > slash + 1:
                # The agent measures the Shannon entropy (bits per byte, 0..8) of the renamed file's first bytes when it can.
                # Encrypted data is close to 8; text, config files and ordinary backups are far lower. A suffix that ordinary
                # software appends counts only if the file really looks encrypted; any other appended suffix counts unless the
                # content is clearly not (entropy unknown keeps the earlier behaviour: counted).
                if path[i:].lower() in BENIGN_APPENDED_SUFFIXES:
                    plausible = ent is not None and ent >= ENTROPY_BENIGN_SUFFIX_MIN
                else:
                    plausible = ent is None or ent >= ENTROPY_APPENDED_MIN
                if plausible:
                    w = self._written.get(key)
                    ts = w.get(path[:i]) if w is not None else None
                    if ts is not None and now - ts <= self.window:
                        kind = "appended"
        if kind is None:
            return None
        hits = self._hits.setdefault(key, {})
        hits[path] = (now, kind)
        if len(hits) < self.min_files:
            return None
        live = {p: v for p, v in hits.items() if now - v[0] <= self.window}
        self._hits[key] = live
        if len(live) < self.min_files:
            return None
        if now - self._last_alert.get(key, -1e18) < COOLDOWN_SEC:
            return None
        self._last_alert[key] = now
        known = sum(1 for _, k in live.values() if k == "known")
        return RansomAlert(severity="critical", files=len(live), known_extension=known, appended_extension=len(live) - known,
                           window_sec=int(self.window), comm=event.get("comm", ""), pid=event.get("pid", 0),
                           sample_files=list(live)[:5])
