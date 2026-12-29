"""Adapters that put today's detector outputs into a Finding. Read-only: they copy fields, they never change a score, a threshold or an alert, and nothing in the live path
calls them yet. A detector that could not score returns None (no Finding), never a zero."""
from __future__ import annotations

from typing import Optional

try:
    from .finding import Evidence, Finding
except ImportError:      # the container runs the detection files flat
    from finding import Evidence, Finding

MAX_RULE_EVIDENCE = 10


def from_rule_detection(det, machine_id: str, ts: float, platform: str = "") -> Optional[Finding]:
    """det: a detection.rules.Detection or a dict with the same fields (rule_id, severity, title, confidence 0-100, evidence list, detection_method)."""
    g = (lambda k: det.get(k)) if isinstance(det, dict) else (lambda k: getattr(det, k, None))
    rule, conf = g("rule_id"), g("confidence")
    if not rule or isinstance(conf, bool) or not isinstance(conf, (int, float)):
        return None
    ev = [Evidence("rule", str(rule), {"title": g("title"), "severity": g("severity"), "method": g("detection_method")})]
    for e in list(g("evidence") or [])[:MAX_RULE_EVIDENCE]:
        if isinstance(e, dict):
            name = e.get("comm") or e.get("file") or e.get("daddr") or e.get("type") or "event"
            ev.append(Evidence("event", str(name), {k: v for k, v in e.items() if k in ("type", "comm", "file", "daddr", "dport", "pid")}))
    return Finding("rule:%s" % rule, str(g("schema_version") or 1), "machine", str(machine_id), float(ts), float(ts), float(conf), "rule_confidence_pct",
                   tuple(ev), str(g("title") or rule), confidence=max(0.0, min(1.0, float(conf) / 100.0)), flag=True,
                   context={"platform": platform}, limits=("hand-written rule; accuracy on real threats is not measured",)).validate()


def from_snn_record(rec: dict) -> Optional[Finding]:
    """rec: one line of snn_shadow_log.jsonl. status 'unavailable' or a missing score gives None (missing is not zero)."""
    if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("score") is None:
        return None
    t = float(rec["t"])
    return Finding("snn_shadow", str(rec.get("model") or "unknown"), "machine", str(rec.get("machine")), t, t + 10.0, float(rec["score"]), "raw_model_score",
                   (Evidence("model_window", "snn:%s" % rec.get("machine"), {"events": rec.get("events"), "threshold": rec.get("threshold"), "sha": rec.get("sha"),
                                                                              "live_max": rec.get("live_max"), "live_alerts": rec.get("live_alerts")}),),
                   "spiking-reservoir score of a 10 s window against the machine's benign fit", confidence=None, flag=rec.get("flag"),
                   context={"cost_ms": rec.get("cost_ms")},
                   limits=("shadow only, never changes a decision", "fitted on one machine", "offline AUROC 0.960 vs 0.988 Mahalanobis is preliminary")).validate()


def from_flow_part(machine: str, window_start: float, window_end: float, part: str, score: float, flow: Optional[tuple] = None, tool: Optional[str] = None,
                   version: str = "flow-v1", platform: str = "", flag: Optional[bool] = None) -> Optional[Finding]:
    """The flow scorer's largest part. part is beacon | fanin | priv; flow = (program, destination network); tool = the identity tool for priv. A part that names
    nothing (no flow and no tool) gives None: the finding would have no evidence."""
    if part == "priv" and tool:
        ev, et, key = Evidence("tool", str(tool)), "process", str(tool)
    elif flow and len(flow) == 2:
        name = "%s -> %s" % (flow[0], flow[1])
        ev, et, key = Evidence("flow", name, {"program": str(flow[0]), "destination": str(flow[1])}), "flow", name
    else:
        return None
    return Finding("flow", version, et, key, float(window_start), float(window_end), float(score), "benign_rarity_log10", (ev,),
                   {"beacon": "a regular flow that benign data never had", "fanin": "more connections on one flow than that flow ever had in benign data",
                    "priv": "an identity-changing tool started"}.get(part, part), confidence=None, flag=flag, context={"machine": machine, "platform": platform, "part": part},
                   limits=("measured on one Linux VM and 5 self-written attacks", "Windows false alarms 535-714/day on a 150-minute baseline (29 Dec)")).validate()
