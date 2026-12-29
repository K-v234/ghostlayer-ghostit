"""GIE-02: behavioural feature schema `ghost.behaviour.v2`. v1 (features.py, locked 17) is untouched and keeps running; v2 is read side by side.

What v2 fixes, each from the audit in docs/intelligence/FEATURE_DICTIONARY.md:
  * every value has an OBSERVED bit: an input that does not exist for the platform, or that the events do not carry, is unobserved, not 0.0
  * network_bytes_out is the sum of real byte counters, only when events carry one (v1: connects x 1500)
  * file_entropy_delta (v1: extension ratio) is split into write_ext_diversity (what v1 really measured, honestly named) and
    file_entropy_mean (mean of a real per-write entropy field, observed only when events carry it)
  * file_write_rate counts writes only (v1 also counted LOLBin launches and /dev/urandom reads)
  * the two history features (always 0.0 in v1) are not in v2 at all
  * shadow_delete_ct looks at the program AND its arguments and ignores .exe / case (v1 matched the bare name 'vssadmin', which Windows never sends)
  * mprotect_exec_rate counts only mprotect events proven executable (prot has PROT_EXEC) and is unobserved when events do not say
  * quality flags: telemetry_loss (a `telemetry_loss` event arrived), late_events, clock_skew, unknown_platform. A degraded window must not be read as a quiet one.
Event names are mapped by EVENT_MAP from what the agents really send (Linux: exec, open, connect, auth_failure, setuid, setgid, capset, ptrace, mmap_exec,
mprotect, telemetry_loss; Windows: process_exec, file_open, file_write, file_delete, file_rename, net_connect). An unlisted name is counted as `unmapped`, never guessed."""
from __future__ import annotations

import math
import os
from dataclasses import dataclass, field

SCHEMA_ID = "ghost.behaviour.v2"
SCHEMA_ID_V3 = "ghost.behaviour.v3"
NAMES = (
    "proc_spawn_rate", "proc_spawn_diversity", "network_conn_rate", "network_dst_diversity", "network_bytes_out",
    "file_write_rate", "write_ext_diversity", "file_entropy_mean", "auth_failure_rate", "privilege_escalation_ct",
    "lolbin_access_ct", "mmap_exec_rate", "mprotect_exec_rate", "entropy_read_rate", "unique_file_ext_writes", "shadow_delete_ct",
)

NAMES_V3 = NAMES + ("net_gap_cv",)
NAMES_V4 = NAMES_V3 + ("exec_chain_ct",)
SCHEMA_ID_V4 = "ghost.behaviour.v4"
NAMES_V5 = NAMES_V4 + ("file_rename_rate", "file_delete_rate", "rename_ext_unique_ct")
SCHEMA_ID_V5 = "ghost.behaviour.v5"
# v5 reads the two Windows file events v2 to v4 left unmapped (field audit 28 Dec 2026, evaluation 29 Dec 2026: 83% of a ransomware-style run was renames and deletes).
# Only Windows sends them; a Windows file_rename carries the NEW name only (old name is not on the event), so no "extension changed" claim is made, only what the new names look like.
EVENT_MAP_V5 = {"file_rename": "rename", "file_delete": "delete"}
PLATFORM_SOURCES_V5 = {"windows": {"rename", "delete"}}
# exec_chain_ct: a downloader/network tool started from a chain of at least two interpreters or shells started inside the same window.
# Lab capture 5: a count of program starts cannot tell a 3-exec "python -> bash -> curl" chain from a dev build that starts thousands of programs.
_CH_SCRIPT = {"python", "python3", "perl", "ruby", "php", "lua", "node", "awk", "gawk", "bash", "sh", "dash", "zsh",
              "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_CH_FETCH = {"curl", "wget", "nc", "ncat", "netcat", "socat", "curl.exe", "certutil.exe", "bitsadmin.exe"}
CHAIN_MAX_HOPS = 6
NET_GAP_MIN_CONNECTS = 5            # fewer distinct connection times than this cannot say anything about regularity
NET_GAP_CV_CAP = 10.0

# producer event name -> canonical name used below. The same table lives in the sender mapper (docs/production_readiness/EVENT_CONTRACT.md).
EVENT_MAP = {
    "exec": "exec", "execve": "exec", "process_exec": "exec",
    "connect": "connect", "tcp_connect": "connect", "net_connect": "connect",
    "open": "open", "file_open": "open",
    "write": "write", "file_write": "write",
    "auth_failure": "auth_failure",
    "setuid": "priv", "setgid": "priv", "capset": "priv", "ptrace": "priv",
    "mmap_exec": "mmap_exec", "mprotect": "mprotect",
    "telemetry_loss": "telemetry_loss",
}
# What each platform can produce at all. A feature whose source is missing for the platform is unobserved there.
PLATFORM_SOURCES = {
    "linux": {"exec", "connect", "open", "write", "auth_failure", "priv", "mmap_exec", "mprotect"},
    "windows": {"exec", "connect", "write"},
}
NEEDS = {                      # feature -> the canonical event source it needs
    "proc_spawn_rate": "exec", "proc_spawn_diversity": "exec", "lolbin_access_ct": "exec", "shadow_delete_ct": "exec",
    "network_conn_rate": "connect", "network_dst_diversity": "connect",
    "file_write_rate": "write", "write_ext_diversity": "write", "unique_file_ext_writes": "write",
    "auth_failure_rate": "auth_failure", "privilege_escalation_ct": "priv", "mmap_exec_rate": "mmap_exec", "mprotect_exec_rate": "mprotect",
    "entropy_read_rate": "open",
}
WRITE_FLAGS = 0x1 | 0x2        # O_WRONLY | O_RDWR
PROT_EXEC = 0x4
LATE_SLACK_S = 30.0
SKEW_SLACK_S = 30.0

try:
    from .features import LOLBIN_PATHS, SENSITIVE_EXTENSIONS, _is_lolbin
except ImportError:                                            # loaded by file path (tests, trainer)
    import importlib.util, sys
    _p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "features.py")
    _s = importlib.util.spec_from_file_location("ghost_behavioral_features_v2dep", _p)
    _m = importlib.util.module_from_spec(_s)
    sys.modules[_s.name] = _m
    _s.loader.exec_module(_m)
    LOLBIN_PATHS, SENSITIVE_EXTENSIONS, _is_lolbin = _m.LOLBIN_PATHS, _m.SENSITIVE_EXTENSIONS, _m._is_lolbin


def _finite(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x))


def shadow_delete(comm, args):
    """True only for a command that deletes shadow copies / backups or disables recovery. Name and arguments both have to match."""
    base = (comm or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    a = (args or "").lower()
    if base == "vssadmin":
        return "delete" in a and "shadow" in a
    if base == "wmic":
        return "shadowcopy" in a and "delete" in a
    if base == "bcdedit":
        return ("recoveryenabled" in a and " no" in a) or "ignoreallfailures" in a
    if base == "wbadmin":
        return "delete" in a and any(w in a for w in ("catalog", "backup", "systemstatebackup"))
    return False


@dataclass
class WindowV2:
    entity_id: str
    platform: str = "unknown"            # 'linux' | 'windows' | 'unknown' (set by the caller from the collector, never guessed from events)
    window_start: float = 0.0            # epoch seconds
    window_sec: float = 15.0
    execs: list = field(default_factory=list)
    connects: list = field(default_factory=list)
    writes: list = field(default_factory=list)
    entropy_reads: int = 0
    auth_failures: int = 0
    priv: int = 0
    mmap_exec: int = 0
    mprotect_exec: int = 0
    mprotect_unknown: int = 0
    shadow: int = 0
    unmapped: int = 0
    lost: int = 0
    late: int = 0
    skewed: int = 0
    seen: set = field(default_factory=set)

    def add_event(self, e: dict):
        t = EVENT_MAP.get(e.get("type") or e.get("event_type") or "")
        ts = e.get("ts") if _finite(e.get("ts")) else None
        if ts is not None and self.window_start:
            tsec = ts / 1e9 if ts > 1e12 else float(ts)
            if tsec < self.window_start - LATE_SLACK_S:
                self.late += 1
            elif tsec > self.window_start + self.window_sec + SKEW_SLACK_S:
                self.skewed += 1
        if t is None:
            self.unmapped += 1
            return
        self.seen.add(t)
        path = e.get("path") or e.get("file") or ""
        if t == "telemetry_loss":
            self.lost += 1
        elif t == "exec":
            self.execs.append(e)
            if shadow_delete(e.get("comm"), e.get("args") or e.get("cmdline")):
                self.shadow += 1
        elif t == "connect":
            self.connects.append(e)
        elif t == "write":
            self.writes.append(e)
        elif t == "open":
            flags = e.get("flags", 0)
            if _finite(flags) and int(flags) & WRITE_FLAGS:
                self.writes.append(e)
                self.seen.add("write")
            if path in ("/dev/urandom", "/dev/random"):
                self.entropy_reads += 1
        elif t == "auth_failure":
            self.auth_failures += 1
        elif t == "priv":
            self.priv += 1
        elif t == "mmap_exec":
            self.mmap_exec += 1
        elif t == "mprotect":
            prot = e.get("prot")
            if _finite(prot):
                self.mprotect_exec += 1 if int(prot) & PROT_EXEC else 0
            else:
                self.mprotect_unknown += 1

    def quality(self):
        q = []
        if self.platform not in PLATFORM_SOURCES:
            q.append("unknown_platform")
        if self.lost:
            q.append("telemetry_loss")
        if self.late:
            q.append("late_events")
        if self.skewed:
            q.append("clock_skew")
        return tuple(q)

    def compute(self):
        """-> (values dict, observed dict, quality tuple). An unobserved value is 0.0 and its observed bit is False."""
        mins, hrs = max(self.window_sec / 60.0, 1e-6), max(self.window_sec / 3600.0, 1e-6)
        src = PLATFORM_SOURCES.get(self.platform, set())
        v, o = {}, {}

        def put(name, value, ok):
            v[name] = float(value) if ok else 0.0
            o[name] = bool(ok)

        for n, need in NEEDS.items():
            o[n] = need in src and self.lost == 0           # a window that lost events cannot prove a count is complete
            v[n] = 0.0
        exec_paths = [x.get("path") or x.get("file") or "" for x in self.execs]
        # A Windows exec event's path/file is the command line (or the image path when none was read); the program is named by `comm`
        # (a name ending .exe) and, when present, `exe`. Lab capture 2: lolbin_access_ct was 0 for every Windows workload because of this.
        lolbin_n = sum(1 for x, p in zip(self.execs, exec_paths) if _is_lolbin(p) or _is_lolbin(x.get("exe") or "") or _is_lolbin(x.get("comm") or ""))
        pairs = {(x.get("ppid", x.get("parent_pid", 0)), x.get("pid", 0)) for x in self.execs if x.get("pid") and x.get("ppid", x.get("parent_pid", 0))}
        weight = lambda x: min(max(int(x.get("coalesced") or 1), 1), 10000) if _finite(x.get("coalesced")) else 1
        n_conn = sum(weight(x) for x in self.connects)
        wpaths = [x.get("path") or x.get("file") or "" for x in self.writes]
        wexts = {os.path.splitext(p)[1].lower() for p in wpaths if p}
        sens = {x for x in wexts if x in SENSITIVE_EXTENSIONS}
        for name, value in (("proc_spawn_rate", len(self.execs) / mins), ("proc_spawn_diversity", len(pairs) / hrs),
                            ("lolbin_access_ct", lolbin_n / hrs), ("shadow_delete_ct", float(self.shadow)),
                            ("network_conn_rate", n_conn / mins),
                            ("network_dst_diversity", len({x.get("daddr") or x.get("path") or x.get("file") or "" for x in self.connects} - {""}) / hrs),
                            ("file_write_rate", len(self.writes) / mins),
                            ("write_ext_diversity", len(sens) / max(len(self.writes), 1)), ("unique_file_ext_writes", len(sens) / hrs),
                            ("auth_failure_rate", self.auth_failures / hrs), ("privilege_escalation_ct", self.priv / hrs),
                            ("mmap_exec_rate", self.mmap_exec / hrs), ("entropy_read_rate", self.entropy_reads / hrs)):
            if o[name]:
                v[name] = float(value)
        # mprotect: only provably executable ones; unknown protection means the count cannot be trusted
        if o["mprotect_exec_rate"] and self.mprotect_unknown == 0:
            v["mprotect_exec_rate"] = self.mprotect_exec / hrs
        else:
            o["mprotect_exec_rate"] = False
        # measured only when the events carry the number
        sent = [x.get("bytes_out", x.get("bytes_sent")) for x in self.connects]
        sent = [float(b) for b in sent if _finite(b) and b >= 0]
        put("network_bytes_out", sum(sent) / mins if sent else 0.0, bool(sent) and self.lost == 0)
        ent = [float(x["entropy"]) for x in self.writes if _finite(x.get("entropy")) and 0.0 <= x["entropy"] <= 8.0]
        put("file_entropy_mean", sum(ent) / len(ent) if ent else 0.0, bool(ent))
        return {n: v[n] for n in NAMES}, {n: o[n] for n in NAMES}, self.quality()

    def usable_for_training(self):
        return not (set(self.quality()) & {"telemetry_loss", "clock_skew", "unknown_platform"})


def _agent_seconds(e):
    """The agent's own event time in seconds (nanoseconds or seconds in, either clock: only differences are used), or None."""
    t = e.get("ts_agent")
    if not _finite(t):
        return None
    return float(t) / 1e9 if t > 1e12 else float(t)


def _base(x):
    return (x or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


def exec_chain_count(execs):
    """Number of fetch/network-tool starts (curl, wget, nc ...) in `execs` whose ancestry, walked through exec events of the same window by pid/ppid,
    holds at least two script interpreters or shells. Events without both pid and ppid cannot be linked and add nothing. Bounded by CHAIN_MAX_HOPS."""
    kind, parent = {}, {}
    for x in execs:
        pid = x.get("pid")
        ppid = x.get("ppid", x.get("parent_pid", 0))
        name = _base(x.get("exe") or x.get("path") or x.get("file") or "") or _base(x.get("comm") or "")
        if not pid or not name:
            continue
        kind.setdefault(pid, set()).add("fetch" if name in _CH_FETCH else ("script" if name in _CH_SCRIPT else "other"))
        if ppid:
            parent.setdefault(pid, ppid)
    n = 0
    for pid, ks in kind.items():
        if "fetch" not in ks:
            continue
        scripts, cur, seen = 0, parent.get(pid), {pid}
        for _ in range(CHAIN_MAX_HOPS):
            if not cur or cur in seen:
                break
            seen.add(cur)
            if "script" in kind.get(cur, ()):
                scripts += 1
            cur = parent.get(cur)
        if scripts >= 2:
            n += 1
    return n


@dataclass
class WindowV3(WindowV2):
    """v2 plus net_gap_cv: how irregular the gaps between connection times are (std/mean of the gaps, capped). A beacon on a timer is regular (low),
    a person browsing is bursty (high). Observed only when connections carry the agent's own time (`ts_agent`), there are at least
    NET_GAP_MIN_CONNECTS distinct times, and the window lost no events. Lab capture 3: beacon runs 0.32 and 0.67, browse runs 1.1 to 1.4 (5 runs, host-wide)."""

    def compute(self):
        v, o, q = super().compute()
        v, o = dict(v), dict(o)
        times = sorted({t for t in (_agent_seconds(x) for x in self.connects) if t is not None})
        gaps = [b - a for a, b in zip(times, times[1:])]
        ok = bool(o.get("network_conn_rate")) and len(times) >= NET_GAP_MIN_CONNECTS and bool(gaps) and sum(gaps) > 0
        if ok:
            m = sum(gaps) / len(gaps)
            sd = math.sqrt(sum((g - m) ** 2 for g in gaps) / len(gaps))
            v["net_gap_cv"] = min(sd / m, NET_GAP_CV_CAP)
        else:
            v["net_gap_cv"] = 0.0
        o["net_gap_cv"] = ok
        return v, o, q


@dataclass
class WindowV4(WindowV3):
    """v3 plus exec_chain_ct (see exec_chain_count). Observed whenever the window's exec source is observed."""

    def compute(self):
        v, o, q = super().compute()
        v, o = dict(v), dict(o)
        v["exec_chain_ct"] = float(exec_chain_count(self.execs))
        o["exec_chain_ct"] = bool(o.get("proc_spawn_rate"))
        return v, o, q


@dataclass
class WindowV5(WindowV4):
    """v4 plus three file-change features, observed only on a platform whose agent sends the event (Windows) and only when the window lost no events:
    file_rename_rate and file_delete_rate (per minute, coalesced counts honoured) and rename_ext_unique_ct (distinct extensions among the NEW names of renames, per hour).
    Linux has no such events in its contract: these three are unobserved there, never 0.0, so no Linux score changes."""
    renames: list = field(default_factory=list)
    deletes: list = field(default_factory=list)

    def add_event(self, e: dict):
        kind = EVENT_MAP_V5.get(e.get("type") or e.get("event_type") or "")
        if kind is None:
            return super().add_event(e)
        (self.renames if kind == "rename" else self.deletes).append(e)

    def compute(self):
        v, o, q = super().compute()
        v, o = dict(v), dict(o)
        mins, hrs = max(self.window_sec / 60.0, 1e-6), max(self.window_sec / 3600.0, 1e-6)
        src = PLATFORM_SOURCES_V5.get(self.platform, set())
        w = lambda x: min(max(int(x.get("coalesced") or 1), 1), 10000) if _finite(x.get("coalesced")) else 1
        ok_r, ok_d = "rename" in src and self.lost == 0, "delete" in src and self.lost == 0
        exts = {os.path.splitext(x.get("path") or x.get("file") or "")[1].lower() for x in self.renames}
        exts.discard("")
        for name, value, ok in (("file_rename_rate", sum(w(x) for x in self.renames) / mins, ok_r),
                                ("file_delete_rate", sum(w(x) for x in self.deletes) / mins, ok_d),
                                ("rename_ext_unique_ct", len(exts) / hrs, ok_r)):
            v[name] = float(value) if ok else 0.0
            o[name] = bool(ok)
        return v, o, q


# ---- v6: Windows privilege, injection and persistence counts (M6, 29 Dec 2026) ------------------------------------------------------------------------
NAMES_V6 = NAMES_V5 + ("inject_ct", "persistence_ct", "token_elevate_ct")
SCHEMA_ID_V6 = "ghost.behaviour.v6"
EVENT_MAP_V6 = {"thread_inject": "inject", "memory_exec": "inject", "service_install": "persist", "scheduled_task": "persist", "token_elevate": "elevate"}
# Sources a Windows agent has been SHOWN to deliver. Empty on purpose: the agent source defines these event types but a code audit (29 Dec 2026) found that only
# thread_inject and memory_exec (Threat-Intelligence ETW) are produced at all, none has appeared in a lab capture yet, and token_elevate, service_install and
# scheduled_task are never produced. model_pipeline/gie/win_source_audit.py reads a lab capture and says which of these can be added here. Until then every v6
# feature is UNOBSERVED (not 0.0) on every platform, so no score can move.
PLATFORM_SOURCES_V6 = {"windows": set()}


@dataclass
class WindowV6(WindowV5):
    """v5 plus inject_ct (thread_inject and memory_exec events), persistence_ct (service_install and scheduled_task) and token_elevate_ct, counts per window with
    coalesced counts honoured. Each is observed only when its source is in PLATFORM_SOURCES_V6 for the platform and the window lost no events."""
    injects: list = field(default_factory=list)
    persists: list = field(default_factory=list)
    elevates: list = field(default_factory=list)

    def add_event(self, e: dict):
        kind = EVENT_MAP_V6.get(e.get("type") or e.get("event_type") or "")
        if kind is None:
            return super().add_event(e)
        {"inject": self.injects, "persist": self.persists, "elevate": self.elevates}[kind].append(e)

    def compute(self):
        v, o, q = super().compute()
        v, o = dict(v), dict(o)
        src = PLATFORM_SOURCES_V6.get(self.platform, set())
        w = lambda x: min(max(int(x.get("coalesced") or 1), 1), 10000) if _finite(x.get("coalesced")) else 1
        for name, rows, need in (("inject_ct", self.injects, "inject"), ("persistence_ct", self.persists, "persist"), ("token_elevate_ct", self.elevates, "elevate")):
            ok = need in src and self.lost == 0
            v[name] = float(sum(w(x) for x in rows)) if ok else 0.0
            o[name] = bool(ok)
        return v, o, q

