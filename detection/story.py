"""Story builder (directive layer 4 and section 7): findings of different detectors for one machine become an ordered story whose every link says whether it was
OBSERVED (the data itself says so) or INFERRED (a rule guessed it from timing or names, with its stated basis).

Rules, all deterministic and explainable:
  * parent/child: an event of step B has ppid equal to the pid of an event of step A (both non-zero) -> OBSERVED "spawned" link.
  * shared name: two steps name the same flow, actor, tool or decoy in their evidence -> INFERRED "same_name" link.
  * timing: step B starts within `max_gap_s` after step A ends -> INFERRED "followed_within" link, with the gap in seconds.
  An inferred link is never worded as fact: the text form says "may be related". Links carry no confidence number (not calibrated).
  Sensor-health findings (silence, rate collapse, loss) that overlap the story are listed as KNOWN BLIND SPOTS, and the story says what it cannot see:
  events the sensors never delivered cannot appear in it.
Pure functions; nothing is sent, blocked or scored; not wired into the live path."""
from __future__ import annotations

from typing import Dict, Iterable, List

try:
    from .finding import Finding
except ImportError:      # the container runs the detection files flat
    from finding import Finding

CANNOT_SEE = "events the sensors never delivered cannot appear in this story"


def _names(f: Finding) -> set:
    return {e.name for e in f.evidence if e.kind in ("flow", "tool", "deception", "rule", "file_set", "process")} | ({f.entity_key} if f.entity_type in ("flow", "process") else set())


def _pids(f: Finding):
    pids, ppids = set(), set()
    for e in f.evidence:
        d = e.detail or {}
        if isinstance(d.get("pid"), int) and d["pid"] > 0:
            pids.add(d["pid"])
        if isinstance(d.get("ppid"), int) and d["ppid"] > 0:
            ppids.add(d["ppid"])
    return pids, ppids


def build(findings: Iterable[Finding], max_gap_s: float = 120.0) -> Dict[str, object]:
    fs = [f.validate() for f in findings]
    sensor = [f for f in fs if f.detector.startswith("sensor_")]
    main = sorted([f for f in fs if not f.detector.startswith("sensor_")], key=lambda f: (f.window_start, f.window_end, f.detector))
    steps = [{"id": i, "detector": f.detector, "entity": f.entity_key, "start": f.window_start, "end": f.window_end, "what": f.reason,
              "evidence": [(e.kind, e.name) for e in f.evidence], "flagged": bool(f.flag)} for i, f in enumerate(main)]
    links: List[dict] = []
    for i, a in enumerate(main):
        apids, _ = _pids(a)
        for j in range(i + 1, len(main)):
            b = main[j]
            _, bppids = _pids(b)
            if apids & bppids:
                links.append({"from": i, "to": j, "kind": "observed", "how": "spawned", "basis": "an event of step %d has the parent pid of an event of step %d" % (j, i)})
            shared = sorted(_names(a) & _names(b))
            if shared:
                links.append({"from": i, "to": j, "kind": "inferred", "how": "same_name", "basis": "both name %s" % ", ".join(shared)})
            gap = b.window_start - a.window_end
            if 0 <= gap <= max_gap_s:
                links.append({"from": i, "to": j, "kind": "inferred", "how": "followed_within", "basis": "step %d started %.0f s after step %d ended" % (j, gap, i)})
    span = (min((f.window_start for f in main), default=None), max((f.window_end for f in main), default=None))
    blind = []
    if span[0] is not None:
        for s in sensor:
            if s.window_end >= span[0] - max_gap_s and s.window_start <= span[1] + max_gap_s:
                blind.append({"machine": s.entity_key, "kind": s.detector, "start": s.window_start, "end": s.window_end, "what": s.reason})
    return {"machine_steps": steps, "links": links, "blind_spots": blind, "cannot_see": CANNOT_SEE,
            "observed_links": sum(1 for l in links if l["kind"] == "observed"), "inferred_links": sum(1 for l in links if l["kind"] == "inferred")}


def to_text(story: Dict[str, object]) -> str:
    L = []
    for s in story["machine_steps"]:
        L.append("step %d [%s] %s (%s)" % (s["id"], s["detector"], s["what"], ", ".join(n for _, n in s["evidence"][:4])))
    for l in story["links"]:
        if l["kind"] == "observed":
            L.append("OBSERVED: step %d -> step %d: %s (%s)" % (l["from"], l["to"], l["how"], l["basis"]))
        else:
            L.append("INFERRED (may be related): step %d -> step %d: %s (%s)" % (l["from"], l["to"], l["how"], l["basis"]))
    for b in story["blind_spots"]:
        L.append("BLIND SPOT: %s" % b["what"])
    L.append("LIMIT: %s" % story["cannot_see"])
    return "\n".join(L)
