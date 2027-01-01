"""M4.1c candidate predicates for R014 and T1547 (pure logic, offline, no live import).

Every candidate answers one question about one live firing or match: RETAIN (the candidate would also have fired), REMOVE (it would not, with an evidence-backed reason) or
UNSCORABLE (the evidence needed is not in the data). UNSCORABLE is never counted as benign and never as removed; reports show it as its own column.

R014 candidates (a live R014 firing is: type open/lsm_open/read by a shell comm on a path containing /tmp/ or /dev/shm/):
  R14-A  sequence: the shell opened F, and an exec event whose file is F follows within EXEC_WINDOW_S.
  R14-B  breadth (EXPLORATORY): distinct /tmp or /dev/shm paths opened by the same process within BREADTH_WINDOW_S is at least K. Breadth is a count of file opens; it is not evidence of malice.
  R14-C  parent chain: the shell's parent is itself a shell (the rule's own shell set). A structural property of the chain, not trust in a name; an unknown parent is UNSCORABLE.
  R14-D  product-owned paths: EXCLUDED by owner decision D-E1. No path exclusion, no process-name allow-list, no suppression of product files exists in this module.

T1547 candidates (a match is an event whose file field the live T1547 function accepts):
  T-A  replay hygiene: drop the engine's own type=detection records (the live engine does not read them: VERIFIED in M4.1a.1). Corrects the reference, not a live problem.
  T-B  event-type gate: open, lsm_open, write, rename, file_write only.
  T-C  path components: directory prefixes, exact rc.local, home-relative names by file name; substring-anywhere matches are removed.
  T-D  write intent: from open flags when they were observed; UNSCORABLE when they were not (the replay export has no flags and the Linux store holds 0 on every row).

PRE-REGISTERED PARAMETERS. Fixed before the first run and never changed after seeing a result. K has three fixed values reported side by side; none is selected."""
from __future__ import annotations

import bisect
import enum
from collections import deque
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple


EXEC_WINDOW_S = 30.0
BREADTH_WINDOW_S = 10.0
BREADTH_K = (10, 20, 50)
SHELLS = ("bash", "sh", "dash", "zsh", "fish")
R014_TYPES = ("open", "lsm_open", "read")
TMP_MARKERS = ("/tmp/", "/dev/shm/")
T_FILE_TYPES = ("open", "lsm_open", "write", "rename", "file_write")
PREREGISTERED = {"EXEC_WINDOW_S": EXEC_WINDOW_S, "BREADTH_WINDOW_S": BREADTH_WINDOW_S, "BREADTH_K": list(BREADTH_K), "SHELLS": list(SHELLS)}
WRITE_BITS = 0o3103   # same bits detection/rules.py R017 uses (O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND)
MAX_EXEC_KEYS = 2_000_000
MAX_PID_KEYS = 100_000


class Verdict(str, enum.Enum):
    RETAIN = "RETAIN"
    REMOVE = "REMOVE"
    UNSCORABLE = "UNSCORABLE"


def is_tmp_path(path: Optional[str]) -> bool:
    return bool(path) and any(m in path for m in TMP_MARKERS)


@dataclass
class Firing:
    """One live R014 firing as the harness saw it. Plain data so the candidates can be tested without the replay."""
    phase: str
    where: str
    cls: str
    ts: float
    comm: str
    pid: int
    ppid: int
    type: str
    file: str
    tree: bool
    scope: tuple
    parent: Optional[str]
    breadth: int
    run_id: Optional[str] = None
    family: Optional[str] = None


class Context:
    """State the candidates need that a single event does not carry. Filled by the observer in time order."""

    def __init__(self):
        self.exec_by_file: Dict[tuple, List[float]] = {}
        self.exec_index_full = False
        self.last_ts: Dict[str, float] = {}
        self._opens: Dict[tuple, deque] = {}
        self._counts: Dict[tuple, Dict[str, int]] = {}

    def see(self, phase: str, ts: float) -> None:
        if ts > self.last_ts.get(phase, float("-inf")):
            self.last_ts[phase] = ts

    def add_exec(self, scope: tuple, file_: str, ts: float) -> None:
        k = (scope, file_)
        if k not in self.exec_by_file and len(self.exec_by_file) >= MAX_EXEC_KEYS:
            self.exec_index_full = True
            return
        self.exec_by_file.setdefault(k, []).append(ts)

    def breadth(self, scope: tuple, pid: int, file_: str, ts: float) -> int:
        """Distinct paths opened by this process in the trailing BREADTH_WINDOW_S, including this event. Time order is required."""
        key = (scope, pid)
        if key not in self._opens and len(self._opens) >= MAX_PID_KEYS:
            for k in list(self._opens)[: MAX_PID_KEYS // 10]:
                self._opens.pop(k, None)
                self._counts.pop(k, None)
        dq = self._opens.setdefault(key, deque())
        cnt = self._counts.setdefault(key, {})
        dq.append((ts, file_))
        cnt[file_] = cnt.get(file_, 0) + 1
        while dq and dq[0][0] < ts - BREADTH_WINDOW_S:
            _, f = dq.popleft()
            cnt[f] -= 1
            if cnt[f] == 0:
                del cnt[f]
        return len(cnt)


# ------------------------------------------------------------------ R014
Result = Tuple[Verdict, str, str]          # verdict, stable reason code, human detail


def r14_identity(f: Firing, ctx: Context) -> Result:
    return Verdict.RETAIN, "live_firing", "unfiltered live R014 firing (reconciliation column)"


def r14_a_sequence(f: Firing, ctx: Context) -> Result:
    times = ctx.exec_by_file.get((f.scope, f.file), [])
    i = bisect.bisect_right(times, f.ts)
    if i < len(times) and times[i] <= f.ts + EXEC_WINDOW_S:
        return Verdict.RETAIN, "exec_follows", "exec of %s %.1f s after the open" % (f.file, times[i] - f.ts)
    if ctx.exec_index_full:
        return Verdict.UNSCORABLE, "exec_index_full", "exec index reached its size cap"
    if f.ts + EXEC_WINDOW_S > ctx.last_ts.get(f.phase, float("-inf")):
        return Verdict.UNSCORABLE, "window_not_observed", "the %.0f s after the open extends past the last event of the phase" % EXEC_WINDOW_S
    return Verdict.REMOVE, "no_exec_in_window", "no exec event with file %s within %.0f s after the open" % (f.file, EXEC_WINDOW_S)


def make_r14_b(k: int) -> Callable[[Firing, Context], Result]:
    def r14_b(f: Firing, ctx: Context) -> Result:
        if not f.pid:
            return Verdict.UNSCORABLE, "no_pid", "event has no pid, so no per-process breadth"
        if f.breadth >= k:
            return Verdict.RETAIN, "breadth_met", "%d distinct tmp paths in %.0f s (K=%d)" % (f.breadth, BREADTH_WINDOW_S, k)
        return Verdict.REMOVE, "breadth_below_k", "%d distinct tmp paths in %.0f s, below K=%d" % (f.breadth, BREADTH_WINDOW_S, k)
    r14_b.__name__ = "r14_b_k%d" % k
    return r14_b


def r14_c_parent(f: Firing, ctx: Context) -> Result:
    if not f.parent:
        return Verdict.UNSCORABLE, "parent_unknown", "parent process name not seen (ppid %s)" % f.ppid
    if f.parent in SHELLS:
        return Verdict.RETAIN, "parent_is_shell", "parent %s is a shell" % f.parent
    return Verdict.REMOVE, "parent_not_shell", "parent %s is not a shell" % f.parent


R14_CANDIDATES: Dict[str, Callable[[Firing, Context], Result]] = {"ORIGINAL": r14_identity, "R14-A": r14_a_sequence}
for _k in BREADTH_K:
    R14_CANDIDATES["R14-B(K=%d)" % _k] = make_r14_b(_k)
R14_CANDIDATES["R14-C"] = r14_c_parent


def dedup_stored(firings: Sequence[Firing], verdicts: Sequence[Verdict], keep: Sequence[Verdict], keyfn: Callable[[Firing], Any] = None) -> Dict[Any, int]:
    """Stored hits the way the live layer stores them: once per second per (comm, tree). Only firings whose verdict is in keep are stored. -> {(phase, cls): n}, or keyed by keyfn(firing) when given"""
    keyfn = keyfn or (lambda f: (f.phase, f.cls))
    out: Dict[Any, int] = {}
    sec, seen = None, set()
    for f, v in zip(firings, verdicts):
        s = int(f.ts)
        if s != sec:
            sec, seen = s, set()
        if v not in keep:
            continue
        k = (f.comm, bool(f.tree))
        if k in seen:
            continue
        seen.add(k)
        key = keyfn(f)
        out[key] = out.get(key, 0) + 1
    return out


# ------------------------------------------------------------------ T1547
def component_match(file_: str, paths: Sequence[str]) -> bool:
    """Path-aware version of the substring test: directory prefixes, an exact file, and home-relative names by file name."""
    for p in paths:
        if p.endswith("/"):
            if file_.startswith(p):
                return True
        elif p.startswith("~/"):
            if file_.rsplit("/", 1)[-1] == p[2:]:
                return True
        elif file_ == p:
            return True
    return False


def t_identity(e: dict, paths: Sequence[str], flags_observed: bool) -> Result:
    return Verdict.RETAIN, "live_match", "unfiltered T1547 match (reconciliation column)"


def t_a_hygiene(e: dict, paths: Sequence[str], flags_observed: bool) -> Result:
    if e.get("type") == "detection":
        return Verdict.REMOVE, "echo_record", "type=detection record written by the engine itself; the live engine does not read its own records"
    return Verdict.RETAIN, "not_echo", "real event"


def t_b_type_gate(e: dict, paths: Sequence[str], flags_observed: bool) -> Result:
    t = e.get("type")
    if t in T_FILE_TYPES:
        return Verdict.RETAIN, "type_allowed", "type %s" % t
    return Verdict.REMOVE, "type_not_allowed", "type %s is not one of %s" % (t, ",".join(T_FILE_TYPES))


def t_c_components(e: dict, paths: Sequence[str], flags_observed: bool) -> Result:
    f = e.get("file") or ""
    if component_match(f, paths):
        return Verdict.RETAIN, "component_match", "path components match"
    return Verdict.REMOVE, "substring_only", "match was a substring inside %r, not a path-component match" % f[:80]


def t_d_write_intent(e: dict, paths: Sequence[str], flags_observed: bool) -> Result:
    t = e.get("type")
    if t in ("write", "file_write", "rename"):
        return Verdict.RETAIN, "type_implies_write", "type %s modifies the file" % t
    if t == "read":
        return Verdict.REMOVE, "read_type", "a read event has no write intent"
    if t in ("open", "lsm_open"):
        if not flags_observed:
            return Verdict.UNSCORABLE, "flags_not_observed", "open flags were not observed (export has none; the Linux store holds 0 on every row)"
        v = e.get("flags")
        if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 0xFFFFFFFF:
            return Verdict.UNSCORABLE, "flags_unknown", "flags absent, null or not a 32-bit non-negative integer"
        if t == "lsm_open":
            return Verdict.UNSCORABLE, "flags_unknown", "lsm_open flags are never populated by the agent: not intent evidence"
        if v & WRITE_BITS:
            return Verdict.RETAIN, "write_flags", "write, create, truncate or append bit set"
        return Verdict.REMOVE, "read_only_flags", "no write bit in the open flags"
    return Verdict.UNSCORABLE, "not_a_file_operation", "type %s is not a file operation with open flags" % t


T_CANDIDATES: Dict[str, Callable[[dict, Sequence[str], bool], Result]] = {
    "ORIGINAL": t_identity, "T-A": t_a_hygiene, "T-B": t_b_type_gate, "T-C": t_c_components, "T-D": t_d_write_intent,
}
