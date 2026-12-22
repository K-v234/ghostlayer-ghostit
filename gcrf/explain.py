"""Explain: the story of one incident, built only from what was recorded (item "Explain").

Nothing here is guessed. Every sentence comes from a database row: the incident, its alerts, the isolation proposal and the case record
(who decided, what proved the result, the human verdict) and the history advice. What is missing is listed under `gaps` instead of being
filled in. `explain()` returns a plain dict (JSON-safe); `render()` turns it into text for the CLI.
The earlier causal-engine/explainability_engine.py works from in-memory pillar scores keyed by process id; this reads the permanent record."""
from . import history as H


class ExplainError(Exception):
    pass


def _t(v):
    return v.isoformat(timespec="seconds") if hasattr(v, "isoformat") else (None if v is None else str(v))


def _pct(x):
    try:
        return "%d%%" % round(float(x) * 100)
    except (TypeError, ValueError):
        return "unknown confidence"


def explain(c, tenant, incident_id, max_alerts=10):
    if not tenant:
        raise ExplainError("a tenant is required")
    inc = c.execute("SELECT * FROM incidents WHERE incident_id = %s AND tenant_id = %s", (incident_id, tenant)).fetchone()
    if inc is None:
        raise ExplainError("no such incident")   # the same answer for another tenant's incident
    alerts = c.execute("SELECT alert_id, source, severity, ts, comm, pid, reason FROM alerts WHERE incident_id = %s AND tenant_id = %s ORDER BY ts LIMIT %s",
                       (incident_id, tenant, max_alerts)).fetchall()
    case = c.execute("SELECT * FROM response_outcomes WHERE tenant_id = %s AND incident_id = %s", (tenant, incident_id)).fetchone()
    prop = c.execute("SELECT * FROM isolation_proposals WHERE tenant_id = %s AND incident_id = %s", (tenant, incident_id)).fetchone()
    withheld = H.withheld_before(c, incident_id)
    sev = inc["severity"]
    tech = "%s (%s)" % (inc["technique_name"], inc["technique_id"])
    srcs = ", ".join(inc["sources"] or []) or "unknown sources"
    gaps, paras = [], []

    paras.append("Ghost IT raised a %s incident on %s: %s, under %s. %d alert(s) from %s support it, with %s confidence.%s" % (
        sev, inc["host"] or "an unnamed host", tech, inc["tactic_name"], inc["alert_count"], srcs, _pct(inc["confidence"]),
        " The incident is now closed." if inc["closed"] else ""))
    if inc["summary"]:
        paras.append("Summary recorded with the incident: %s." % inc["summary"].rstrip("."))
    if alerts:
        seen = []
        for a in alerts:
            r = (a["reason"] or "").strip()
            if r and r not in seen:
                seen.append(r)
        if seen:
            paras.append("What the alerts say: " + "; ".join(seen[:3]) + ".")
    else:
        gaps.append("no alert rows are stored for this incident, so the individual alert reasons are not available")

    resp = None
    if case is not None:
        resp = {k: (_t(case[k]) if k.endswith("_at") else case[k]) for k in
                ("outcome_id", "endpoint_id", "trigger", "decision", "decided_by", "outcome", "fencing_token", "released_by", "verdict",
                 "verdict_by", "verdict_note", "why", "isolated_at", "released_at", "verdict_at")}
        resp["outcome_id"] = str(resp["outcome_id"])
        resp["witnesses"] = [w.get("name") for w in ((case["verification"] or {}).get("witnesses") or []) if isinstance(w, dict)]
        paras.append("Response: " + case["why"].rstrip(".") + ".")
        if case["outcome"] != "pending" and not case["verdict"]:
            gaps.append("no human verdict yet: nobody has recorded whether this was a real attack (gcrf.cli isolation-verdict)")
        if case["outcome"] == "pending":
            gaps.append("the proposal is still waiting for a named human to decide")
    elif withheld:
        paras.append("No isolation was proposed: the history for this technique on this tenant (only false alarms, no confirmed attacks) held the automatic proposal back. An operator can still propose one.")
    elif sev != "critical":
        paras.append("No isolation was proposed: automatic proposals are only made for critical incidents, and this one is %s." % sev)
    elif inc["closed"]:
        paras.append("No isolation was proposed before the incident was closed.")
    else:
        gaps.append("no isolation case is linked to this incident (no proposal was made yet)")

    hist = None
    if case is not None:
        hist = H.advise(c, tenant, case["endpoint_id"], inc["technique_id"])
        if hist.get("note"):
            paras.append("History: " + hist["note"] + ".")

    tl = [(inc["created_at"], "incident opened (%s, %s)" % (sev, tech))]
    if alerts:
        tl.append((alerts[0]["ts"], "first alert: %s%s" % (alerts[0]["source"], (" in " + alerts[0]["comm"]) if alerts[0]["comm"] else "")))
        if len(alerts) > 1:
            tl.append((alerts[-1]["ts"], "latest alert shown: %s" % alerts[-1]["source"]))
    if prop is not None:
        tl.append((prop["created_at"], "isolation proposed by %s (%s)" % (prop["requested_by"], prop["source"])))
        if prop["decided_at"]:
            tl.append((prop["decided_at"], "%s by %s%s" % ("approved" if prop["status"] != "denied" else "denied", prop["decided_by"],
                                                         (": " + prop["decision_note"]) if prop["decision_note"] else "")))
    if case is not None:
        if case["isolated_at"]:
            tl.append((case["isolated_at"], "endpoint isolated (fencing token %s)" % case["fencing_token"]))
        if case["released_at"]:
            tl.append((case["released_at"], "isolation released%s" % ((" by " + case["released_by"]) if case["released_by"] else "")))
        if case["verdict_at"]:
            tl.append((case["verdict_at"], "verdict %s by %s" % (case["verdict"], case["verdict_by"])))
        ids = [str(i) for i in (case["command_ids"] or [])]
        if ids:
            for r in c.execute("SELECT at, event, actor FROM command_audit WHERE tenant_id = %s AND command_id::text = ANY(%s) ORDER BY at LIMIT 20",
                               (tenant, ids)).fetchall():
                tl.append((r["at"], "command %s%s" % (r["event"], (" (%s)" % r["actor"]) if r["actor"] else "")))
    tl = [(a, b) for a, b in tl if a is not None]
    tl.sort(key=lambda x: x[0])

    # The stored records every statement above comes from, so a reader (or a test) can follow each one back to its row.
    earlier = []
    if case is not None and inc["technique_id"]:
        earlier = [str(r["outcome_id"]) for r in c.execute(
            "SELECT outcome_id FROM response_outcomes WHERE tenant_id = %s AND features ->> 'technique' = %s AND outcome <> 'pending' "
            "AND outcome_id <> %s ORDER BY created_at", (tenant, inc["technique_id"], case["outcome_id"])).fetchall()]
    records = {"incident": inc["incident_id"], "alerts": [str(a["alert_id"]) for a in alerts],
               "proposal": str(prop["proposal_id"]) if prop is not None else None,
               "outcome": str(case["outcome_id"]) if case is not None else None,
               "recovery": str(case["recovery_id"]) if case is not None and case["recovery_id"] else None,
               "commands": [str(i) for i in ((case["command_ids"] or []) if case is not None else []) if not isinstance(i, dict)] +
                           [str(i["command_id"]) for i in ((case["command_ids"] or []) if case is not None else []) if isinstance(i, dict)],
               "earlier_outcomes": earlier}
    iv = c.execute("SELECT verdict, verdict_by, verdict_at, verdict_note FROM incident_verdicts WHERE tenant_id = %s AND incident_id = %s",
                   (tenant, incident_id)).fetchone()
    incident_verdict = None if iv is None else {"verdict": iv["verdict"], "verdict_by": iv["verdict_by"], "verdict_at": _t(iv["verdict_at"]),
                                                "verdict_note": iv["verdict_note"]}
    return {"incident_id": inc["incident_id"], "tenant_id": tenant, "records": records, "incident_verdict": incident_verdict, "host": inc["host"], "severity": sev, "confidence": inc["confidence"],
            "technique": inc["technique_id"], "technique_name": inc["technique_name"], "tactic": inc["tactic_name"], "closed": inc["closed"],
            "alert_count": inc["alert_count"], "sources": inc["sources"] or [],
            "headline": "%s on %s: %s" % (sev.capitalize(), inc["host"] or "unnamed host", inc["technique_name"]),
            "narrative": paras, "alerts": [{"source": a["source"], "severity": a["severity"], "at": _t(a["ts"]), "process": a["comm"], "reason": a["reason"]} for a in alerts],
            "response": resp, "history": hist, "timeline": [{"at": _t(a), "what": b} for a, b in tl], "gaps": gaps}


def render(e):
    out = [e["headline"], "=" * len(e["headline"])]
    out += e["narrative"]
    if e["timeline"]:
        out += ["", "Timeline:"] + ["  %s  %s" % (t["at"], t["what"]) for t in e["timeline"]]
    if e["gaps"]:
        out += ["", "Not known / not yet done:"] + ["  - " + g for g in e["gaps"]]
    return "\n".join(out)
