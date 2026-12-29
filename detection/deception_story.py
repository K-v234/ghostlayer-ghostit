"""Deception hit to evidence (directive layer 7): a canary or decoy hit becomes a Finding that names the decoy, the method and the actor, plus the other events
that were really observed around it; plus two honest measurements: coverage (which decoys were ever exercised) and false triggers (hits by known benign actors).

Pure functions over event dicts; nothing is read from a clock, sent or blocked, and nothing is wired into the live path. Event shape is the canary forwarder's
(deception/canary/alerts.py): comm "canary", type "canary_hit", canary_id, canary_extra, daddr (the actor: an IP or a process name), file, reasons, ts in ns.
A hit with no other event around it says so (`related: []`); missing is not zero and nothing is invented."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

try:
    from .finding import Evidence, Finding
except ImportError:      # the container runs the detection files flat
    from finding import Evidence, Finding

LIMITS = ("a decoy can be touched by a scanner, a backup job or an administrator: false triggers are counted separately, not assumed zero",
          "related events are those the sensors saw; absence of related events is not proof the actor did nothing else")
RELATED_MAX = 25


def _sec(ts):
    return float(ts) / 1e9 if isinstance(ts, (int, float)) and ts > 1e12 else float(ts)


def event_ref(e: dict) -> str:
    return str(e.get("event_id") or "%s:%s:%s" % (e.get("machine_id", ""), e.get("ts", ""), e.get("pid", "")))


def is_hit(e: dict) -> bool:
    return isinstance(e, dict) and e.get("type") == "canary_hit" and bool(e.get("canary_id")) and e.get("ts") is not None


def related_events(hit: dict, events: Iterable[dict], window_s: float = 300.0) -> List[dict]:
    """Events seen within window_s of the hit that involve the same actor (as destination, source or program) on the same machine, nearest first."""
    actor = str(hit.get("daddr") or "")
    t0 = _sec(hit["ts"])
    machine = hit.get("machine_id")
    out = []
    for e in events:
        if not isinstance(e, dict) or e is hit or e.get("ts") is None or e.get("type") == "canary_hit":
            continue
        if machine and e.get("machine_id") and e.get("machine_id") != machine:
            continue
        dt = abs(_sec(e["ts"]) - t0)
        if dt > window_s or not actor:
            continue
        if actor in (str(e.get("daddr") or ""), str(e.get("saddr") or ""), str(e.get("comm") or "")):
            out.append((dt, e))
    out.sort(key=lambda p: p[0])
    return [e for _, e in out[:RELATED_MAX]]


def hit_to_finding(hit: dict, events: Iterable[dict] = (), window_s: float = 300.0, benign_actors: Iterable[str] = ()) -> Optional[Finding]:
    """None when the event is not a canary hit. The finding's evidence is the decoy (named) then the related events actually observed. A hit by an actor on
    `benign_actors` is still reported (never hidden) but marked in context so it can be counted as a false trigger."""
    if not is_hit(hit):
        return None
    extra = hit.get("canary_extra") if isinstance(hit.get("canary_extra"), dict) else {}
    method = next((r[7:] for r in (hit.get("reasons") or []) if isinstance(r, str) and r.startswith("method:")), "unknown")
    ttype = next((r[11:] for r in (hit.get("reasons") or []) if isinstance(r, str) and r.startswith("canary_hit:")), "unknown")
    actor = str(hit.get("daddr") or "unknown")
    t = _sec(hit["ts"])
    rel = related_events(hit, events, window_s)
    ev = [Evidence("deception", str(hit["canary_id"]), {"token_type": ttype, "method": method, "what": hit.get("file"), "actor": actor, **{k: extra[k] for k in ("probe", "proto", "bytes") if k in extra}},
                   (event_ref(hit),))]
    for e in rel:
        ev.append(Evidence("event", str(e.get("comm") or e.get("type") or "event"),
                           {"type": e.get("type"), "daddr": e.get("daddr"), "dport": e.get("dport"), "file": e.get("file"), "seconds_from_hit": round(_sec(e["ts"]) - t, 3)},
                           (event_ref(e),)))
    benign = actor in set(benign_actors)
    return Finding("deception_hit", "v1", "flow", "%s -> %s" % (actor, hit["canary_id"]), t, t, 100.0, "rule_confidence_pct", tuple(ev),
                   "decoy %s touched (%s) by %s; %d related event(s) observed within %.0f s" % (hit["canary_id"], method, actor, len(rel), window_s),
                   confidence=None, flag=True, context={"machine": hit.get("machine_id"), "related": len(rel), "known_benign_actor": benign}, limits=LIMITS).validate()


def coverage(inventory: Iterable[str], hits: Iterable[dict], exercised: Iterable[str] = ()) -> Dict[str, object]:
    """Which decoys exist, which were ever touched, and which were exercised by a deliberate test. `never_exercised` are decoys nobody has shown to work."""
    inv = sorted(set(inventory))
    touched = {h.get("canary_id") for h in hits if is_hit(h)}
    tested = set(exercised)
    return {"decoys": len(inv), "touched": sorted(set(inv) & touched), "unknown_ids_seen": sorted(touched - set(inv)),
            "tested_by_drill": sorted(set(inv) & tested), "never_exercised": sorted(set(inv) - touched - tested),
            "coverage_fraction": (len(set(inv) & (touched | tested)) / len(inv)) if inv else None}


def false_triggers(hits: Iterable[dict], benign_actors: Iterable[str]) -> Dict[str, object]:
    """Hits by actors on the benign list (scanners, backup, admins). Reported, not hidden; the rate is None when there were no hits (not 0)."""
    hs = [h for h in hits if is_hit(h)]
    ba = set(benign_actors)
    fb = [h for h in hs if str(h.get("daddr") or "") in ba]
    by_actor: Dict[str, int] = {}
    for h in fb:
        by_actor[str(h.get("daddr"))] = by_actor.get(str(h.get("daddr")), 0) + 1
    return {"hits": len(hs), "from_known_benign": len(fb), "by_actor": by_actor, "false_trigger_rate": (len(fb) / len(hs)) if hs else None}
