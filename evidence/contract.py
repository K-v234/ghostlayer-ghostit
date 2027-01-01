"""Evidence contract. An edge is OBSERVED only when the canonical fields that prove it were actually observed. Otherwise it is
INFERRED (with the reason) or UNKNOWN. A Finding always states supporting, contradicting and missing evidence, even when a list is empty.

Why: causal-engine/graph.py (40% status) links processes by pid and carries no observed/inferred label; pids are reused, and the
Windows native record has no process start time, so a pid-only parent link is a guess and must not be shown as a fact."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

from telemetry.availability import Availability as A
from telemetry.record import CanonicalRecord


class Relation(str, Enum):
    OBSERVED = "observed"
    INFERRED = "inferred"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Edge:
    kind: str                       # spawned, wrote, connected, ...
    src: str
    dst: str
    relation: Relation
    basis: str                      # why it has this label, in words and field names
    sources: Tuple[str, ...] = ()   # ids of the records the edge rests on (never empty for OBSERVED)

    def __post_init__(self):
        if self.relation is Relation.OBSERVED and not self.sources:
            raise ValueError("an OBSERVED edge must name the records it rests on")
        if not self.basis:
            raise ValueError("an edge must say why it has its label")


def _has(rec: CanonicalRecord, *names: str) -> bool:
    return all(rec.get(n).has_value for n in names)


def parent_edge(rec: CanonicalRecord, record_id: str) -> Edge:
    """Parent-to-child link of a process start. OBSERVED only with pid, ppid AND both start times (names the process instances, so pid
    reuse cannot confuse it). With ids but no start times it is INFERRED; without ids it is UNKNOWN."""
    if rec.canonical_type != "process_exec":
        raise ValueError("not a process start")
    if not _has(rec, "pid", "ppid"):
        return Edge("spawned", "?", "?", Relation.UNKNOWN, "pid or ppid not available (" + ", ".join(
            "%s=%s" % (n, rec.get(n).state.value) for n in ("pid", "ppid")) + ")")
    child, parent = "pid:%s" % rec.get("pid").value, "pid:%s" % rec.get("ppid").value
    if _has(rec, "process_start_time_ns", "parent_start_time_ns"):
        return Edge("spawned", "%s@%s" % (parent, rec.get("parent_start_time_ns").value), "%s@%s" % (child, rec.get("process_start_time_ns").value),
                    Relation.OBSERVED, "pid, ppid and both start times observed", (record_id,))
    missing = [n for n in ("process_start_time_ns", "parent_start_time_ns") if not rec.get(n).has_value]
    return Edge("spawned", parent, child, Relation.INFERRED,
                "pid and ppid observed but %s unavailable, so pid reuse cannot be ruled out" % ", ".join(
                    "%s (%s)" % (n, rec.get(n).state.value) for n in missing))


def file_edge(rec: CanonicalRecord, record_id: str) -> Edge:
    """Process-to-file link. The process is identified by pid alone unless start time is present, and the path may be cut."""
    if rec.canonical_type not in ("file_open", "file_write", "file_rename", "file_delete"):
        raise ValueError("not a file event")
    if not _has(rec, "pid") or not _has(rec, "path"):
        return Edge(rec.canonical_type, "?", "?", Relation.UNKNOWN, "pid or path not available")
    src, dst = "pid:%s" % rec.get("pid").value, rec.get("path").value
    notes = []
    if rec.get("path").state is A.TRUNCATED:
        notes.append("path is truncated")
    if not rec.get("process_start_time_ns").has_value:
        notes.append("process start time unavailable (%s)" % rec.get("process_start_time_ns").state.value)
    if notes:
        return Edge(rec.canonical_type, src, dst, Relation.INFERRED, "; ".join(notes))
    return Edge(rec.canonical_type, "%s@%s" % (src, rec.get("process_start_time_ns").value), dst, Relation.OBSERVED,
                "pid, start time and full path observed", (record_id,))


@dataclass(frozen=True)
class Confidence:
    value: float                   # 0..1
    meaning: str                   # what the number is (for example "uncalibrated rule weight"), never left empty

    def __post_init__(self):
        if not 0.0 <= self.value <= 1.0:
            raise ValueError("confidence must be within 0..1")
        if not self.meaning.strip():
            raise ValueError("confidence must say what it means")


@dataclass(frozen=True)
class Finding:
    finding_id: str
    produced_by: str                                   # rule or model id and version
    supporting: Tuple[Edge, ...]
    contradicting: Tuple[str, ...]                     # always given, may be empty
    missing_telemetry: Tuple[str, ...]                 # always given, may be empty
    confidence: Confidence
    timeline: Tuple[Tuple[int, str], ...] = ()         # (time_ns, record_id), ordered by the caller's stated clock
    related: Tuple[str, ...] = ()

    def __post_init__(self):
        if not self.finding_id or not self.produced_by:
            raise ValueError("finding needs an id and the rule or model that produced it")
        if not self.supporting:
            raise ValueError("a finding needs supporting evidence")

    @property
    def observed_share(self) -> float:
        return sum(e.relation is Relation.OBSERVED for e in self.supporting) / len(self.supporting)

    def summary(self) -> Dict[str, object]:
        """What a reader must see: how much of the support is observed fact, what is inferred, what is unknown, what is missing."""
        c = {r.value: sum(e.relation is r for e in self.supporting) for r in Relation}
        return {"finding_id": self.finding_id, "produced_by": self.produced_by, "edges": c, "observed_share": self.observed_share,
                "contradicting": list(self.contradicting), "missing_telemetry": list(self.missing_telemetry),
                "confidence": self.confidence.value, "confidence_meaning": self.confidence.meaning,
                "all_observed": c["inferred"] == 0 and c["unknown"] == 0}
