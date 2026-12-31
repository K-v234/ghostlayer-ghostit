"""M4.1b B1: canonical event view and rule applicability table (candidate, offline).

The live rules (detection/rules.py) are written for Linux event names (exec, open, connect, unlink) and Linux comm names. A Windows event is named process_exec, file_open, net_connect ...
and its comm ends in .exe. This module builds a read-only canonical view of an event and says, for every rule, whether that rule can evaluate the event, can never evaluate it on this
platform, cannot evaluate it for lack of a field, or has no event of the kind it needs. It never edits an event, never invents a field and never turns "not observed" into a value.

Results are explicit states; an unsupported event is never reported as "evaluated and clean"."""
from __future__ import annotations

import enum
import types
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple

PLATFORMS = ("linux", "windows")


class State(str, enum.Enum):
    OK = "OK"                      # a mapping exists (identity on Linux)
    UNSUPPORTED = "UNSUPPORTED"    # well-formed event whose type has no mapping on this platform
    MALFORMED = "MALFORMED"        # not a mapping, no usable type, or an unknown platform


class Applicability(str, enum.Enum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"        # the rule tests Linux-only content (paths, tools) that does not exist on this platform
    UNSCORABLE = "UNSCORABLE"                # the rule applies but the platform never provides a field it needs
    UNSUPPORTED = "UNSUPPORTED"              # the event type the rule needs has not been observed on this platform


class Outcome(str, enum.Enum):
    EVALUATED = "EVALUATED"
    NOT_ELIGIBLE = "NOT_ELIGIBLE"            # the rule does not look at this event type
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNSCORABLE = "UNSCORABLE"                # a required field was not observed on this event
    UNSUPPORTED = "UNSUPPORTED"
    MALFORMED = "MALFORMED"


# native event name -> canonical (Linux) name. Windows names observed in the captures (M4.1a W2). Anything else is UNSUPPORTED, not guessed.
WINDOWS_TYPE_MAP: Dict[str, str] = {"process_exec": "exec", "net_connect": "connect", "file_delete": "unlink", "file_write": "write", "file_open": "open"}
WINDOWS_NON_TELEMETRY = frozenset({"detection"})       # records the engine itself wrote into the store
CANONICAL_FIELDS = ("comm", "args", "file", "daddr", "dport", "flags", "pid", "ppid")


def normalise_windows_comm(comm: str) -> str:
    """lower case, quotes and directory removed, one trailing .exe removed. 'C:\\Windows\\System32\\VSSADMIN.EXE' -> 'vssadmin'."""
    s = comm.strip().strip('"').strip("'")
    s = s.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return s[:-4] if s.endswith(".exe") else s


@dataclass(frozen=True)
class CanonicalEvent:
    platform: str
    state: State
    native_type: Optional[str]
    canonical_type: Optional[str]
    comm_native: Optional[str]
    comm_norm: Optional[str]
    native: Mapping[str, Any]                 # read-only copy of every native field (the extension structure)
    missing: Tuple[str, ...]                  # fields of CANONICAL_FIELDS whose key is absent
    null_fields: Tuple[str, ...]              # fields present with the value None
    reasons: Tuple[str, ...]

    def observed(self, name: str) -> bool:
        """a field counts as observed when the key exists and holds something other than None or an empty string"""
        v = self.native.get(name)
        return name in self.native and v is not None and v != ""


def canonicalise(event: Any, platform: str) -> CanonicalEvent:
    if platform not in PLATFORMS:
        return CanonicalEvent(str(platform), State.MALFORMED, None, None, None, None, types.MappingProxyType({}), (), (), ("unknown platform",))
    if not isinstance(event, Mapping):
        return CanonicalEvent(platform, State.MALFORMED, None, None, None, None, types.MappingProxyType({}), (), (), ("event is not a mapping",))
    native = types.MappingProxyType(dict(event))
    missing = tuple(f for f in CANONICAL_FIELDS if f not in native)
    nulls = tuple(f for f in CANONICAL_FIELDS if f in native and native[f] is None)
    t = native.get("type")
    comm = native.get("comm")
    comm_native = comm if isinstance(comm, str) else None
    reasons = []
    if not isinstance(t, str) or not t:
        return CanonicalEvent(platform, State.MALFORMED, None, None, comm_native, None, native, missing, nulls, ("type missing or not a string",))
    if comm is not None and not isinstance(comm, str):
        reasons.append("comm is not a string")
    if platform == "linux":
        return CanonicalEvent(platform, State.OK, t, t, comm_native, comm_native, native, missing, nulls, tuple(reasons))     # identity: the live rules already speak Linux
    if t in WINDOWS_NON_TELEMETRY:
        return CanonicalEvent(platform, State.UNSUPPORTED, t, None, comm_native, None, native, missing, nulls, tuple(reasons) + ("engine-written record, not telemetry",))
    c = WINDOWS_TYPE_MAP.get(t)
    if c is None:
        return CanonicalEvent(platform, State.UNSUPPORTED, t, None, comm_native, None, native, missing, nulls, tuple(reasons) + ("no mapping defined for this event type",))
    return CanonicalEvent(platform, State.OK, t, c, comm_native, normalise_windows_comm(comm_native) if comm_native is not None else None, native, missing, nulls, tuple(reasons))


def rule_view(ce: CanonicalEvent, native_comm: bool = False) -> Optional[Dict[str, Any]]:
    """A plain dict for the unchanged rules: canonical type, normalised comm (unless native_comm), every other field exactly as observed. Fields are never added.
    Returns None for an event that is not OK."""
    if ce.state is not State.OK:
        return None
    v = dict(ce.native)
    v["type"] = ce.canonical_type
    if ce.comm_native is not None and not native_comm:
        v["comm"] = ce.comm_norm
    return v


@dataclass(frozen=True)
class RuleSpec:
    rule: str
    types: Optional[FrozenSet[str]]           # canonical types the rule looks at; None = any
    fields: Tuple[str, ...]                   # fields that must be observed for the rule to be scored
    linux: Applicability
    windows: Applicability
    windows_reason: str
    native_comm: bool = False                 # True: the rule already knows Windows names and must see the native comm
    args_types: Optional[FrozenSet[str]] = None   # args are only expected on these canonical types; elsewhere an empty args is not a gap


_X = frozenset({"exec"})
_C = frozenset({"connect"})
_O = frozenset({"open", "lsm_open", "read"})
A_, N_, U_, S_ = Applicability.APPLICABLE, Applicability.NOT_APPLICABLE, Applicability.UNSCORABLE, Applicability.UNSUPPORTED

RULE_SPECS: Dict[str, RuleSpec] = {s.rule: s for s in (
    RuleSpec("R001", frozenset({"canary_hit"}), (), A_, S_, "no canary_hit event type observed in the Windows captures (M4.1a W2)"),
    RuleSpec("R002", None, ("file",), A_, N_, "tests /etc/shadow, a Linux path"),
    RuleSpec("R003", _C, ("dport",), A_, A_, "port test is platform independent; needs dport, which the export lacks unless joined from the store"),
    RuleSpec("R004", _C, ("daddr",), A_, A_, "interpreter comm list matches after .exe is removed (python, node ...)"),
    RuleSpec("R005", _C, ("daddr", "dport"), A_, A_, "shell comm list (bash, sh ...) exists on Windows only through a Unix shell; needs dport"),
    RuleSpec("R012", _C, ("daddr",), A_, A_, "tool comm list (nc, ncat, socat, nmap) matches after .exe is removed"),
    RuleSpec("R006", _X, ("file",), A_, N_, "tests '/nmap', '/nc' ... forward-slash path fragments"),
    RuleSpec("R007", frozenset({"unlink"}), ("file",), A_, N_, "tests /var/log, a Linux path"),
    RuleSpec("R008", _X, ("args",), A_, N_, "tests /tmp and /dev/shm in the arguments, Linux paths"),
    RuleSpec("R014", _O, ("file",), A_, N_, "tests /tmp/ and /dev/shm/ shell reads, Linux paths and shells"),
    RuleSpec("R015", _O, ("file",), A_, A_, "credential file-name patterns (.env, id_rsa, credentials.json ...) are path-separator independent; browser-profile markers are Linux-only"),
    RuleSpec("R016", None, ("args",), A_, A_, "argument signatures (ptrace, LD_PRELOAD=) are platform independent", args_types=_X),
    RuleSpec("R017", frozenset({"open", "lsm_open", "write"}), ("file",), A_, N_, "tests Linux persistence paths (/etc/cron.d, /etc/systemd/system ...)"),
    RuleSpec("R018", None, ("args",), A_, A_, "literal 'vssadmin delete shadows' and three more strings; see B2 for the shapes it misses", args_types=_X),
    RuleSpec("R009", None, ("file",), A_, N_, "sequence: /etc/passwd + shadow + exec, Linux paths"),
    RuleSpec("R010", None, ("file",), A_, N_, "sequence: open under /tmp then exec from /tmp, Linux paths"),
    RuleSpec("R011", None, ("file",), A_, N_, "sequence: three sensitive Linux files read by one process"),
    RuleSpec("C14_CMDLINE", None, ("args",), A_, A_, "LOLBin command-line patterns already target Windows; native comm kept", native_comm=True, args_types=_X),
    RuleSpec("C14_CHAIN", _X, ("ppid",), A_, A_, "parent-child chains already include Windows names; native comm kept; needs the parent seen earlier", native_comm=True),
    RuleSpec("T1490", None, ("args",), A_, A_, "literal 'vssadmin delete shadows' and three more strings; same shape gap as R018", native_comm=True, args_types=_X),
)}
SEQUENCE_RULES = ("R009", "R010", "R011")


def _present(ce: CanonicalEvent, name: str) -> bool:
    v = ce.native.get(name)
    if name == "dport":
        try:
            return int(v) > 0
        except (TypeError, ValueError):
            return False
    if name == "ppid":
        try:
            return int(v) > 0
        except (TypeError, ValueError):
            return False
    return name in ce.native and v is not None and v != ""


def eligibility(rule: str, ce: CanonicalEvent) -> Tuple[Outcome, str]:
    """Event-level classification for one rule. Order: malformed, unsupported event, rule does not look at this type, platform status, then required fields."""
    if ce.state is State.MALFORMED:
        return Outcome.MALFORMED, "; ".join(ce.reasons)
    spec = RULE_SPECS[rule]
    if ce.state is State.UNSUPPORTED:
        return Outcome.UNSUPPORTED, "; ".join(ce.reasons)
    if spec.types is not None and ce.canonical_type not in spec.types:
        return Outcome.NOT_ELIGIBLE, "rule does not look at %s events" % ce.canonical_type
    status = spec.linux if ce.platform == "linux" else spec.windows
    if status is Applicability.NOT_APPLICABLE:
        return Outcome.NOT_APPLICABLE, spec.windows_reason if ce.platform == "windows" else "not applicable"
    if status is Applicability.UNSUPPORTED:
        return Outcome.UNSUPPORTED, spec.windows_reason
    for f in spec.fields:
        if not _present(ce, f):
            if f == "args" and spec.args_types is not None and ce.canonical_type not in spec.args_types:
                return Outcome.NOT_ELIGIBLE, "this event type carries no command line by design"
            return Outcome.UNSCORABLE, "field %s not observed" % f
    return Outcome.EVALUATED, ""


def applicability_table() -> Dict[str, Dict[str, str]]:
    return {r: {"linux": s.linux.value, "windows": s.windows.value, "windows_reason": s.windows_reason, "types": sorted(s.types) if s.types else ["any"], "fields": list(s.fields),
                "native_comm": s.native_comm} for r, s in RULE_SPECS.items()}
