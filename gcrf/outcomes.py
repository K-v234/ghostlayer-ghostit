"""Outcome memory (table response_outcomes): one row per isolation case, kept in step with the proposal by gcrf/isolation_desk.py.
Every function takes the caller's open connection, so the case and the proposal change in ONE transaction.
`why` is rebuilt from the stored facts after every step: it can never claim more than the row shows."""
from psycopg.types.json import Jsonb

VERDICTS = ("true_positive", "false_positive", "unknown")


class OutcomeError(Exception):
    pass


def _features(source, severity, evidence):
    ev, f = evidence or {}, {"source": source, "severity": severity}
    for k in ("rule", "rules", "tactic", "technique", "alert_count", "confidence", "sources", "host", "history"):
        if k in ev:
            f[k] = ev[k]
    d = ev.get("diagnosis")
    if isinstance(d, dict):
        f["diagnosis"] = d.get("classification")
        f["signals"] = d.get("signals", [])
    return f


def _why(o):
    f, parts = o["features"] or {}, []
    if o["trigger"] == "incident":
        parts.append("incident %s on %s: %s (%s), %s alert(s) from %s, confidence %s" % (
            (o["incident_id"] or "")[:8], f.get("host", "?"), f.get("technique", "?"), f.get("severity", "?"), f.get("alert_count", "?"),
            ",".join(f.get("sources") or []) or "?", f.get("confidence", "?")))
    elif o["trigger"] == "engine":
        parts.append("GCRF diagnosed %s (signals: %s)" % (f.get("diagnosis", "?"), ",".join(f.get("signals") or []) or "?"))
    else:
        parts.append("an operator asked for isolation")
    hist = (f.get("history") or {}).get("note")
    if hist:
        parts.append("history: " + hist)
    if o["decision"] == "isolate":
        parts.append("approved by %s" % o["decided_by"])
    elif o["decision"] == "deny":
        parts.append("denied by %s" % o["decided_by"])
    v = o["verification"] or {}
    res = {
        "pending": "waiting for a decision" if not o["decision"] else "approved, not yet executed",
        "denied": "nothing was isolated",
        "expired": "expired without a decision, nothing was isolated",
        "cancelled": "cancelled (the incident was closed), nothing was isolated",
        "simulated": "simulation: nothing was sent to the agent",
        "failed": "isolation FAILED: %s" % (v.get("error") or "see the recovery record"),
        "isolated": "isolated (fencing token %s), proven by %s" % (o["fencing_token"], ", ".join(w["name"] for w in v.get("witnesses", [])) or "the agent"),
        "released": "isolated (fencing token %s), then released by %s" % (o["fencing_token"], o["released_by"]),
    }[o["outcome"]]
    text = "; ".join(parts) + ". " + res[0].upper() + res[1:]
    note = o.get("_note")
    if note:
        text += ". Note: " + note
    if o["verdict"]:
        text += ". Verdict: %s by %s" % (o["verdict"], o["verdict_by"])
    return text


def refresh_why(c, pid):
    o = c.execute("SELECT o.*, p.decision_note AS _note FROM response_outcomes o JOIN isolation_proposals p USING (proposal_id) WHERE o.proposal_id = %s", (pid,)).fetchone()
    if o is not None:
        c.execute("UPDATE response_outcomes SET why = %s, updated_at = now() WHERE proposal_id = %s", (_why(o)[:2000], pid))


def open_case(c, proposal_id, tenant, endpoint, incident_id, source, severity, evidence):
    c.execute("INSERT INTO response_outcomes (tenant_id, endpoint_id, proposal_id, incident_id, trigger, features) VALUES (%s, %s, %s, %s, %s, %s) "
              "ON CONFLICT (proposal_id) DO NOTHING",
              (tenant, endpoint, proposal_id, incident_id, source, Jsonb(_features(source, severity, evidence))))
    refresh_why(c, proposal_id)


def decide(c, pid, decision, who):
    c.execute("UPDATE response_outcomes SET decision = %s, decided_by = %s, decided_at = now(), outcome = CASE WHEN %s = 'deny' THEN 'denied' ELSE outcome END "
              "WHERE proposal_id = %s", (decision, who, decision, pid))
    refresh_why(c, pid)


def sync_closed(c):
    """Proposals that expired or were cancelled in bulk."""
    rows = c.execute("UPDATE response_outcomes o SET outcome = p.status FROM isolation_proposals p WHERE o.proposal_id = p.proposal_id "
                     "AND p.status IN ('expired', 'cancelled') AND o.outcome = 'pending' RETURNING o.proposal_id").fetchall()
    for r in rows:
        refresh_why(c, r["proposal_id"])


def executed(c, pid, status, result, rid, token):
    """status: executed | simulated | failed (what the desk recorded on the proposal)."""
    o = c.execute("SELECT tenant_id, endpoint_id FROM response_outcomes WHERE proposal_id = %s", (pid,)).fetchone()
    if o is None:
        return
    commands_sent, ver = [], {}
    if rid:
        commands_sent = [{"command_id": str(r["command_id"]), "kind": r["kind"], "status": r["status"]} for r in c.execute(
            "SELECT command_id, kind, status FROM commands WHERE tenant_id = %s AND endpoint_id = %s AND idempotency_key LIKE %s ORDER BY created_at",
            (o["tenant_id"], o["endpoint_id"], rid + "-%")).fetchall()]
        a = c.execute("SELECT detail FROM command_audit WHERE event = 'isolated_by_gcrf' AND detail ->> 'recovery_id' = %s ORDER BY audit_id DESC LIMIT 1", (rid,)).fetchone()
        if a:
            d = a["detail"]
            ver = {"rule_hash": d.get("rule_hash"), "external_witness": d.get("external_witness"), "expires_at": d.get("expires_at"),
                   "witnesses": [{"name": w.get("name"), "ok": w.get("ok"), "source": w.get("source")} for w in d.get("witnesses", [])]}
    if status == "failed":
        ver["error"] = ((result or {}).get("error") or "")[:300]
    outcome = "isolated" if status == "executed" else status
    c.execute("UPDATE response_outcomes SET outcome = %s, recovery_id = %s, fencing_token = %s, command_ids = %s, verification = %s, "
              "isolated_at = CASE WHEN %s = 'isolated' THEN now() END WHERE proposal_id = %s",
              (outcome, rid, token, Jsonb(commands_sent), Jsonb(ver), outcome, pid))
    refresh_why(c, pid)


def released(c, tenant, endpoint, who):
    r = c.execute("UPDATE response_outcomes SET outcome = 'released', released_at = now(), released_by = %s WHERE outcome_id = ("
                  "SELECT outcome_id FROM response_outcomes WHERE tenant_id = %s AND endpoint_id = %s AND outcome = 'isolated' "
                  "ORDER BY isolated_at DESC LIMIT 1) RETURNING proposal_id", (who, tenant, endpoint)).fetchone()
    if r:
        refresh_why(c, r["proposal_id"])


def release_unconfirmed(c, tenant, endpoint):
    r = c.execute("UPDATE response_outcomes SET outcome = 'isolated', released_at = NULL, released_by = NULL WHERE outcome_id = ("
                  "SELECT outcome_id FROM response_outcomes WHERE tenant_id = %s AND endpoint_id = %s AND outcome = 'released' "
                  "ORDER BY released_at DESC LIMIT 1) RETURNING proposal_id", (tenant, endpoint)).fetchone()
    if r:
        refresh_why(c, r["proposal_id"])


def set_verdict(c, outcome_id, who, verdict, note=""):
    from control import commands
    if not who:
        raise OutcomeError("the name of the person giving the verdict is required")
    if verdict not in VERDICTS:
        raise OutcomeError("verdict must be one of %s" % ", ".join(VERDICTS))
    try:
        import uuid
        uuid.UUID(str(outcome_id))
    except ValueError:
        raise OutcomeError("not an outcome id: %r" % outcome_id)
    o = c.execute("SELECT * FROM response_outcomes WHERE outcome_id = %s", (outcome_id,)).fetchone()
    if o is None:
        raise OutcomeError("no such outcome")
    if o["outcome"] == "pending":
        raise OutcomeError("the case is still open: decide it first")
    c.execute("UPDATE response_outcomes SET verdict = %s, verdict_by = %s, verdict_at = now(), verdict_note = %s WHERE outcome_id = %s",
              (verdict, who, note[:500], outcome_id))
    refresh_why(c, o["proposal_id"])
    commands.audit(c, None, o["tenant_id"], o["endpoint_id"], "isolation_verdict", who, {"outcome_id": str(outcome_id), "verdict": verdict, "note": note[:200]})


def listing(c, limit=20, tenant=None, endpoint=None):
    q, p = "SELECT * FROM response_outcomes WHERE true", []
    if tenant:
        q += " AND tenant_id = %s"; p.append(tenant)
    if endpoint:
        q += " AND endpoint_id = %s"; p.append(endpoint)
    return c.execute(q + " ORDER BY created_at DESC LIMIT %s", p + [limit]).fetchall()
