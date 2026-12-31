"""M4.1b B3: file-open flags as explicit evidence states (candidate, offline).

The live R017 treats a missing flags field as 'assume write' and a present integer by its open-flag bits. The replay export has no flags column and the harness writes 0 for every row, so
'not observed' and 'read-only' look the same there. This module keeps them apart:

  ABSENT   the key is not on the event          (http-mode pipeline events; the replay export once the harness default is removed)
  NULL     the key is present with None
  ZERO     explicit integer 0                   (O_RDONLY)
  SET      explicit non-zero integer
  INVALID  anything else: bool, string, float, negative, above 32 bits

and maps them to an intent: READ_ONLY, WRITE_INTENT or UNKNOWN. ABSENT, NULL and INVALID are UNKNOWN, never read-only and never benign.
Evidence modes describe where an event came from; they are bounding configurations, not claims about the product (owner decision D-A):
  TOPIC            flags as the agent sent them (CODE-DERIVED; not representable from the current export)
  HTTP             flags removed (the pipeline mapper drops them)
  EXPORT_ZERO      the M4.0 harness default: every row gets flags 0
Nothing here changes the live rule. R017 persistence recall is not measurable from the current captures."""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

WRITE_BITS = 0o3103            # O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND, as used by detection/rules.py
MAX_FLAGS = 0xFFFFFFFF


class FlagState(str, enum.Enum):
    ABSENT = "ABSENT"
    NULL = "NULL"
    ZERO = "ZERO"
    SET = "SET"
    INVALID = "INVALID"


class Intent(str, enum.Enum):
    READ_ONLY = "READ_ONLY"
    WRITE_INTENT = "WRITE_INTENT"
    UNKNOWN = "UNKNOWN"


class Mode(str, enum.Enum):
    TOPIC = "TOPIC"
    HTTP = "HTTP"
    EXPORT_ZERO = "EXPORT_ZERO"


@dataclass(frozen=True)
class FlagEvidence:
    state: FlagState
    value: Optional[int]
    intent: Intent
    note: str


def classify(event: Mapping[str, Any], lsm_flags_populated: bool = False) -> FlagEvidence:
    """Evidence carried by one open-type event. For lsm_open the agent never sets flags (CODE-DERIVED, agent/ebpf), so a zero there is not read-only evidence unless lsm_flags_populated."""
    if "flags" not in event:
        return FlagEvidence(FlagState.ABSENT, None, Intent.UNKNOWN, "flags not present")
    v = event["flags"]
    if v is None:
        return FlagEvidence(FlagState.NULL, None, Intent.UNKNOWN, "flags present but null")
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > MAX_FLAGS:
        return FlagEvidence(FlagState.INVALID, None, Intent.UNKNOWN, "flags value %r is not a 32-bit non-negative integer" % (v,))
    lsm = event.get("type") == "lsm_open" and not lsm_flags_populated
    if v == 0:
        if lsm:
            return FlagEvidence(FlagState.ZERO, 0, Intent.UNKNOWN, "lsm_open flags are never populated by the agent: zero is not read-only evidence")
        return FlagEvidence(FlagState.ZERO, 0, Intent.READ_ONLY, "explicit zero (O_RDONLY)")
    if lsm:
        return FlagEvidence(FlagState.SET, v, Intent.UNKNOWN, "lsm_open flags are not expected to be populated")
    if v & WRITE_BITS:
        return FlagEvidence(FlagState.SET, v, Intent.WRITE_INTENT, "write, create, truncate or append bit set")
    return FlagEvidence(FlagState.SET, v, Intent.READ_ONLY, "non-zero flags without a write bit")


def apply_mode(event: Mapping[str, Any], mode: Mode) -> Dict[str, Any]:
    """A copy of the event as it would arrive in the given evidence mode. TOPIC leaves the event as it is."""
    e = dict(event)
    if mode is Mode.HTTP:
        e.pop("flags", None)
    elif mode is Mode.EXPORT_ZERO:
        e["flags"] = 0
    return e


def live_r017_fires(evidence: FlagEvidence) -> bool:
    """What the unchanged live R017 does with this evidence on a persistence-path open: absent keeps the old 'assume write' behaviour; a number follows the bits.
    Null and invalid values are not numbers, so the live rule also assumes write. Checked against the real rule by the tests."""
    if evidence.state in (FlagState.ABSENT, FlagState.NULL, FlagState.INVALID):
        return True
    return bool(evidence.value & WRITE_BITS)
