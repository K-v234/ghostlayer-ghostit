"""Evidence graph view (Phase 4b, offline). Turns a sequence of canonical records into labelled edges (OBSERVED / INFERRED / UNKNOWN) and
reports where a pid-only provenance graph (causal-engine/graph.py style) would present a guess as a fact. Nothing live imports this and
graph.py is not changed or replaced: this is the measuring instrument for the later migration, not the migration itself.

Rules: an event type with no edge rule is COUNTED as skipped, never silently dropped; a process id that appears with two different start
times is reported as ambiguous, because a bare pid link to it cannot be trusted."""
from __future__ import annotations

from collections import Counter
from typing import Dict, Iterable, List, Sequence, Tuple

from telemetry.availability import Availability as A
from telemetry.record import CanonicalRecord

from .contract import Edge, Relation, file_edge, parent_edge

_FILE_TYPES = ("file_open", "file_write", "file_rename", "file_delete")


def net_edge(rec: CanonicalRecord, record_id: str) -> Edge:
    """Process-to-destination link. OBSERVED needs pid, process start time, a destination address and a valid port."""
    if rec.canonical_type != "net_connect":
        raise ValueError("not a network connect")
    if not rec.get("pid").has_value or not rec.get("dst_addr").has_value:
        return Edge("connected", "?", "?", Relation.UNKNOWN, "pid or destination address not available")
    src = "pid:%s" % rec.get("pid").value
    port = rec.get("dst_port")
    dst = "%s:%s" % (rec.get("dst_addr").value, port.value) if port.has_value else str(rec.get("dst_addr").value)
    notes: List[str] = []
    if not port.has_value:
        notes.append("destination port unavailable (%s)" % port.state.value)
    if not rec.get("process_start_time_ns").has_value:
        notes.append("process start time unavailable (%s)" % rec.get("process_start_time_ns").state.value)
    if rec.get("dst_addr").state is A.TRUNCATED:
        notes.append("destination address is truncated")
    if notes:
        return Edge("connected", src, dst, Relation.INFERRED, "; ".join(notes))
    return Edge("connected", "%s@%s" % (src, rec.get("process_start_time_ns").value), dst, Relation.OBSERVED,
                "pid, start time, destination and port observed", (record_id,))


def edges_from(records: Sequence[Tuple[str, CanonicalRecord]]) -> Tuple[List[Edge], Dict[str, int]]:
    """(record_id, record) pairs -> (edges, skipped-by-canonical-type). Every record yields one edge or one skip count."""
    edges: List[Edge] = []
    skipped: Counter = Counter()
    for rid, rec in records:
        ct = rec.canonical_type
        if ct == "process_exec":
            edges.append(parent_edge(rec, rid))
        elif ct in _FILE_TYPES:
            edges.append(file_edge(rec, rid))
        elif ct == "net_connect":
            edges.append(net_edge(rec, rid))
        else:
            skipped[ct] += 1
    return edges, dict(skipped)


def ambiguous_pids(records: Iterable[Tuple[str, CanonicalRecord]]) -> Dict[str, Tuple[int, ...]]:
    """pids that appear as a process start with two or more different start times: a bare pid edge to them is not trustworthy."""
    seen: Dict[str, set] = {}
    for _rid, rec in records:
        if rec.canonical_type != "process_exec":
            continue
        p, st = rec.get("pid"), rec.get("process_start_time_ns")
        if p.has_value and st.has_value:
            seen.setdefault("pid:%s" % p.value, set()).add(st.value)
    return {k: tuple(sorted(v)) for k, v in seen.items() if len(v) > 1}


def legacy_claim_gap(edges: Sequence[Edge], ambiguous: Dict[str, Tuple[int, ...]] = None) -> Dict[str, object]:
    """What a pid-only graph would state as fact that this view cannot: every non-OBSERVED edge, plus any bare-pid edge touching an
    ambiguous pid. `claimed_as_fact` is len(edges) for a pid-only graph (it labels nothing)."""
    ambiguous = ambiguous or {}
    counts = {r.value: sum(e.relation is r for e in edges) for r in Relation}
    touching = [e for e in edges if any(e.src == k or e.dst == k for k in ambiguous)]
    return {"edges": len(edges), "claimed_as_fact_by_pid_only_graph": len(edges), "observed": counts["observed"],
            "inferred": counts["inferred"], "unknown": counts["unknown"],
            "overclaimed": len(edges) - counts["observed"],
            "overclaimed_share": None if not edges else (len(edges) - counts["observed"]) / len(edges),
            "edges_touching_ambiguous_pid": len(touching)}
