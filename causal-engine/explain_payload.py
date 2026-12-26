"""WI-CA-03: an explanation payload for a process, rebuilt from event ids rather than free text.

explanation_for(store, root_node_id, endpoint_resource=None) returns
  {"root", "edges": [{"src","dst","type","event_id"}], "event_ids": [...sorted, unique],
   "context": {"resource","owner","criticality_score","known"}, "complete": bool, "missing": [...]}
Every edge must trace to an event id; edges that do not (rows written before WI-CA-02) are listed in 'missing' and set
complete=false, so an incomplete explanation never reads as a full one. Context comes ONLY from the operator catalog
(gcrf/criticality.py); an unknown resource says unknown, with criticality 100, and is never guessed from a name."""
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def _context(resource):
    if not resource:
        return {"resource": "", "known": False, "owner": "", "criticality_score": 100}
    try:
        from gcrf.criticality import lookup
        r = lookup(resource)
    except Exception:           # noqa: BLE001
        r = {"criticality_score": 100, "owner": "", "unknown_dependencies": True}
    return {"resource": resource, "known": not r.get("unknown_dependencies", True), "owner": r.get("owner", ""),
            "criticality_score": r.get("criticality_score", 100)}


def explanation_for(store, root_node_id, endpoint_resource=None, depth=3):
    sub = store.get_subgraph(root_node_id, depth)
    ids = {n["id"] for n in sub["nodes"]}
    rows = store.conn.execute(
        "SELECT edge_id, src_id, dst_id, etype, source_event_id FROM prov_edges WHERE src_id = ANY(?) AND dst_id = ANY(?) ORDER BY ts, edge_id",
        [sorted(ids), sorted(ids)]).fetchall()
    edges, missing = [], []
    for edge_id, s, d, t, ev in rows:
        edges.append({"src": s, "dst": d, "type": t, "event_id": ev or ""})
        if not ev:
            missing.append(edge_id)
    return {"root": root_node_id, "edges": edges, "event_ids": sorted({e["event_id"] for e in edges if e["event_id"]}),
            "context": _context(endpoint_resource), "complete": bool(edges) and not missing, "missing": missing}
