"""M4.1b B2: Windows command-line normaliser and recovery-inhibit matcher (candidate, offline).

Normalisation never discards the raw input and says which operations it applied. Matching has three outcomes:
  MATCH       the executable was observed AND the discriminating arguments were observed whole
  NO_MATCH    the executable and enough of the arguments were observed to say the command is something else
  UNSCORABLE  the evidence cannot decide: no executable, no arguments, only flags, or the part that decides was cut off
A fragment that merely resembles a malicious command (for example '/all /quiet' alone) is UNSCORABLE, never MATCH.
Stored Windows command lines are cut at 55 bytes (M4.1a W10); a line that reaches the cap is treated as possibly truncated and its last token is not used as evidence.
A command line whose program is not a recovery tool but whose text mentions one (powershell -Command "vssadmin ...", conhost, an interpreter, a script host) is UNSCORABLE: the wrapper is not supported
and the line is not guessed to be harmful or harmless. Only 'cmd /c' and 'cmd /k' are unwrapped.
MATCH means the command SHAPE matched a recovery-inhibiting form. It does not establish that the activity was malicious: scoped or routine administrative forms (for example 'delete shadows /for=C: /oldest')
have the same shape, and the false-positive risk of that is not measured here.
This module judges a command line. It does not say the command ran, succeeded or was malicious."""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import List, Optional, Tuple

TRUNCATION_CAP = 55
RECOVERY_TOOLS = ("vssadmin", "wmic", "wbadmin", "bcdedit")
MENTION_TERMS = RECOVERY_TOOLS + ("shadowcopy",)


def mentions_recovery_tool(args: Optional[str]) -> bool:
    """True when the argument text names a recovery tool or the shadowcopy object. Used to find lines the normaliser cannot judge because another program wraps them."""
    return isinstance(args, str) and any(t in args.lower() for t in MENTION_TERMS)


class Outcome(str, enum.Enum):
    MATCH = "MATCH"
    NO_MATCH = "NO_MATCH"
    UNSCORABLE = "UNSCORABLE"


class Completeness(str, enum.Enum):
    COMPLETE = "COMPLETE"
    TRUNCATED = "TRUNCATED"            # the stored line reaches the cap: its tail may be missing
    NO_ARGS = "NO_ARGS"
    NO_EXECUTABLE = "NO_EXECUTABLE"    # arguments without a program


@dataclass(frozen=True)
class NormResult:
    raw_comm: Optional[str]
    raw_args: Optional[str]
    exe: str                           # normalised program, '' if none was observed
    args: Tuple[str, ...]              # normalised tokens after the program (and after any cmd /c wrapper)
    ops: Tuple[str, ...]               # operations applied, in order
    completeness: Completeness
    outcome: Outcome
    rule: str                          # which recovery form matched, '' otherwise
    explanation: str


def normalise_exe(s: str) -> str:
    t = s.strip().strip('"').strip("'").replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return t[:-4] if t.endswith(".exe") else t


def tokenise(s: str) -> Tuple[List[str], bool]:
    """Windows-style split: whitespace separates, double quotes group and are removed, backslashes are literal. -> (tokens, unterminated_quote)"""
    out, cur, q, has = [], [], False, False
    for ch in s:
        if ch == '"':
            q, has = not q, True
        elif ch.isspace() and not q:
            if has or cur:
                out.append("".join(cur))
                cur, has = [], False
        else:
            cur.append(ch)
    if has or cur:
        out.append("".join(cur))
    return out, q


def _looks_like_program(tok: str) -> bool:
    t = tok.strip('"').lower()
    return t.endswith(".exe") or "\\" in t or "/" in t and not t.startswith("/")


def _unwrap(exe: str, tokens: List[str], ops: List[str], depth: int = 0) -> Tuple[str, List[str]]:
    """cmd /c <command> and cmd /k <command>: the inner command is judged. Depth limited to three wrappers."""
    if exe != "cmd" or depth >= 3:
        return exe, tokens
    idx = next((i for i, t in enumerate(tokens) if t.lower() in ("/c", "/k", "/r")), None)
    if idx is None:
        return exe, tokens
    inner = tokens[idx + 1:]
    if len(inner) == 1 and " " in inner[0]:
        inner, _ = tokenise(inner[0])
    if not inner:
        return exe, tokens
    ops.append("unwrap_cmd")
    return _unwrap(normalise_exe(inner[0]), inner[1:], ops, depth + 1)


def parse(comm: Optional[str], args: Optional[str], cap: int = TRUNCATION_CAP):
    """-> (exe, tokens, reliable_tokens, ops, completeness). Nothing is guessed: a missing program stays missing."""
    ops: List[str] = []
    rc = comm if isinstance(comm, str) else ""
    ra = args if isinstance(args, str) else ""
    if comm is not None and not isinstance(comm, str):
        ops.append("ignored_non_string_comm")
    if args is not None and not isinstance(args, str):
        ops.append("ignored_non_string_args")
    toks, open_q = tokenise(ra)
    if ra != ra.strip() or "  " in ra:
        ops.append("collapse_whitespace")
    if open_q:
        ops.append("unterminated_quote")
    exe = ""
    if rc.strip():
        exe = normalise_exe(rc)
        if rc.strip().lower() != exe:
            ops.append("normalise_exe")
        if toks and normalise_exe(toks[0]) == exe and (toks[0].strip('"').lower() in (exe, exe + ".exe") or _looks_like_program(toks[0])):
            toks = toks[1:]
            ops.append("drop_leading_exe_token")
    elif toks and (_looks_like_program(toks[0]) or normalise_exe(toks[0]) in RECOVERY_TOOLS):
        exe, toks = normalise_exe(toks[0]), toks[1:]
        ops.append("exe_from_args")
    exe, toks = _unwrap(exe, toks, ops)
    truncated = len(ra.encode("utf-8", "ignore")) >= cap
    reliable = list(toks[:-1]) if (truncated and toks and not ra.endswith((" ", "\t"))) else list(toks)
    if truncated:
        ops.append("possible_truncation")
    if not ra.strip():
        comp = Completeness.NO_ARGS
    elif not exe:
        comp = Completeness.NO_EXECUTABLE
    elif truncated:
        comp = Completeness.TRUNCATED
    else:
        comp = Completeness.COMPLETE
    return exe, toks, reliable, ops, comp


def _positional(tokens: List[str]) -> List[str]:
    return [t.lower() for t in tokens if t and not t.startswith(("/", "-"))]


def _adjacent(tokens: List[str], a: str, b: str) -> bool:
    low = [t.lower() for t in tokens]
    return any(low[i] == a and low[i + 1] == b for i in range(len(low) - 1))


def match_recovery_inhibit(comm: Optional[str], args: Optional[str], cap: int = TRUNCATION_CAP) -> NormResult:
    exe, toks, rel, ops, comp = parse(comm, args, cap)
    cut = comp is Completeness.TRUNCATED

    def res(o: Outcome, rule: str, why: str) -> NormResult:
        return NormResult(comm if isinstance(comm, str) else None, args if isinstance(args, str) else None, exe, tuple(toks), tuple(ops), comp, o, rule, why)

    if comp is Completeness.NO_ARGS:
        return res(Outcome.UNSCORABLE, "", "no arguments observed")
    if not exe:
        return res(Outcome.UNSCORABLE, "", "executable not observed; arguments alone cannot be attributed to a tool")
    if exe not in RECOVERY_TOOLS:
        if mentions_recovery_tool(args):
            ops.append("unsupported_wrapper")
            return res(Outcome.UNSCORABLE, "", "program %r is not a recovery tool but the command line names one: wrapper not supported, not judged" % exe)
        return res(Outcome.UNSCORABLE if cut else Outcome.NO_MATCH, "", "not a recovery tool" + ("; line possibly truncated" if cut else ""))
    low = [t.lower() for t in rel]
    if exe == "vssadmin":
        pos = _positional(rel)
        if len(pos) >= 2 and pos[0] == "delete" and pos[1] == "shadows":
            return res(Outcome.MATCH, "vssadmin_delete_shadows", "vssadmin observed with 'delete shadows' present whole")
        if pos and pos[0] != "delete":
            return res(Outcome.NO_MATCH, "", "vssadmin sub-command is %r" % pos[0])
        if len(pos) >= 2:
            return res(Outcome.NO_MATCH, "", "vssadmin delete %r is not 'delete shadows'" % pos[1])
        if not pos:
            return res(Outcome.UNSCORABLE, "", "vssadmin with flags only (%s): no sub-command observed" % " ".join(toks))
        return res(Outcome.UNSCORABLE, "", "vssadmin 'delete' without an object observed")
    if exe == "wmic":
        if "shadowcopy" in low and "delete" in low:
            return res(Outcome.MATCH, "wmic_shadowcopy_delete", "wmic observed with 'shadowcopy' and 'delete'")
        return res(Outcome.UNSCORABLE if cut else Outcome.NO_MATCH, "", "wmic without shadowcopy delete" + ("; line possibly truncated" if cut else ""))
    if exe == "wbadmin":
        if "delete" in low and any(t in low for t in ("catalog", "systemstatebackup", "backup")):
            return res(Outcome.MATCH, "wbadmin_delete", "wbadmin observed with 'delete' and a backup object")
        if "delete" in low or cut:
            return res(Outcome.UNSCORABLE, "", "wbadmin 'delete' without an object, or line possibly truncated")
        return res(Outcome.NO_MATCH, "", "wbadmin without delete")
    # bcdedit
    if "/set" in low and (_adjacent(rel, "recoveryenabled", "no") or _adjacent(rel, "bootstatuspolicy", "ignoreallfailures")):
        return res(Outcome.MATCH, "bcdedit_disable_recovery", "bcdedit /set with a recovery-disabling value")
    return res(Outcome.UNSCORABLE if cut else Outcome.NO_MATCH, "", "bcdedit without a recovery-disabling /set" + ("; line possibly truncated" if cut else ""))
