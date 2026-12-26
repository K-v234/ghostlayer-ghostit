"""A structured RECOMMENDATION from a fused risk score (WI-GC-04). It replaces the retired autonomous_response decide() call in decision.py.

It never acts, never signals a process, never writes a store and has no switch to turn action on: the output is a dict for the logs and for the
operator workflow (isolation proposals, GCRF). Anything that actually changes a host goes through GCRF / the operator approval flow, and every
recommendation says so (requires_human_approval is always True). Thresholds are the old ladder's, so what was a simulated tier 2 is now a tier 2
recommendation."""
from __future__ import annotations

import json
import logging

log = logging.getLogger(__name__)

MIN_SCORE = 75            # below this no recommendation at all
MIN_PILLARS = 2           # one pillar alone is never enough

LADDER = (
    {"tier": 1, "action": "throttle_network", "min_score": 75, "description": "rate-limit the process's network I/O"},
    {"tier": 2, "action": "suspend_process", "min_score": 85, "description": "suspend (not kill) the process, reversible, keeps state"},
    {"tier": 3, "action": "isolate_host", "min_score": 95, "description": "isolate the host from the network: last resort"},
)


def recommend(entity, score, pillars, reasoning="") -> dict:
    """Returns {"decision": "no_recommendation", ...} or a recommendation dict with a tier. Pure function apart from one log line."""
    pillars = list(pillars or [])
    if score < MIN_SCORE:
        return {"decision": "no_recommendation", "reason": "below the score floor", "score": score}
    if len(pillars) < MIN_PILLARS:
        return {"decision": "no_recommendation", "reason": "one pillar alone is not enough", "score": score}
    chosen = None
    for t in LADDER:
        if score >= t["min_score"]:
            chosen = t
    if chosen is None:
        return {"decision": "no_recommendation", "reason": "no tier threshold met", "score": score}
    rec = {"decision": "recommendation", "entity": str(entity), "tier": chosen["tier"], "action": chosen["action"],
           "description": chosen["description"], "score": score, "pillars": pillars, "reasoning": str(reasoning)[:300],
           "requires_human_approval": True, "actions_enabled": False}
    log.warning("RECOMMENDATION %s", json.dumps(rec, sort_keys=True))
    return rec
