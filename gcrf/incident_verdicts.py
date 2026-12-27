"""Human verdicts on incidents (table incident_verdicts), and the label rows the learning loop reads.
Every function takes the caller's open connection. A verdict is a named person's judgement; nothing here changes how detection or response behave."""
import uuid  # noqa: F401  (kept for symmetry with outcomes.py)

from psycopg.types.json import Jsonb

VERDICTS = ("true_positive", "false_positive", "unknown", "benign_admin_activity", "needs_more_evidence", "duplicate")


class VerdictError(Exception):
    pass


def set_verdict(c, tenant, incident_id, who, verdict, note=""):
    """Record (or replace) the verdict on one incident of this tenant. Raises VerdictError for an unknown incident, another tenant's incident,
    a missing name or a bad verdict; another tenant's incident is reported exactly like one that does not exist."""
    from control import commands
    from gcrf.isolation_desk import _incident_rules
    who = (who or "").strip()
    if not who:
        raise VerdictError("the name of the person giving the verdict is required")
    if verdict not in VERDICTS:
        raise VerdictError("verdict must be one of %s" % ", ".join(VERDICTS))
    inc = c.execute("SELECT incident_id, host, severity, technique_id FROM incidents WHERE incident_id = %s AND tenant_id = %s",
                    (incident_id, tenant)).fetchone()
    if inc is None:
        raise VerdictError("no such incident")
    rules = _incident_rules(c, incident_id)
    before = c.execute("SELECT verdict, verdict_by FROM incident_verdicts WHERE incident_id = %s", (incident_id,)).fetchone()
    c.execute("INSERT INTO incident_verdicts (incident_id, tenant_id, host, severity, technique_id, rules, verdict, verdict_by, verdict_note) "
              "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
              "ON CONFLICT (incident_id) DO UPDATE SET verdict = EXCLUDED.verdict, verdict_by = EXCLUDED.verdict_by, verdict_at = now(), "
              "verdict_note = EXCLUDED.verdict_note, rules = EXCLUDED.rules",
              (incident_id, tenant, inc["host"], inc["severity"], inc["technique_id"], Jsonb(rules), verdict, who, (note or "")[:500]))
    detail = {"incident_id": incident_id, "verdict": verdict, "note": (note or "")[:200]}
    if before:
        detail["replaced"] = {"verdict": before["verdict"], "by": before["verdict_by"]}
    c.execute("DELETE FROM incident_verdict_confirmations WHERE incident_id = %s", (incident_id,))     # a new judgement needs its own confirmation
    commands.audit(c, None, tenant, inc["host"] or "-", "incident_verdict", who, detail)


BENIGN_KINDS = ("false_positive", "benign_admin_activity")


def confirm(c, tenant, incident_id, who, note=""):
    """A SECOND person confirms a benign verdict (the two-person rule for turning a real alert into a 'benign' training label). Raises VerdictError for a
    missing name, an incident of another tenant or without a benign verdict, or the person who gave the verdict (they cannot confirm their own)."""
    from control import commands
    who = (who or "").strip()
    if not who:
        raise VerdictError("the name of the confirming person is required")
    v = c.execute("SELECT verdict, verdict_by, host FROM incident_verdicts WHERE incident_id = %s AND tenant_id = %s", (incident_id, tenant)).fetchone()
    if v is None:
        raise VerdictError("no such incident verdict")
    if v["verdict"] not in BENIGN_KINDS:
        raise VerdictError("only a benign verdict (%s) needs confirmation" % ", ".join(BENIGN_KINDS))
    if who == v["verdict_by"]:
        raise VerdictError("the person who gave the verdict cannot confirm it")
    c.execute("INSERT INTO incident_verdict_confirmations (incident_id, tenant_id, confirmed_by, note) VALUES (%s, %s, %s, %s) "
              "ON CONFLICT (incident_id, confirmed_by) DO UPDATE SET confirmed_at = now(), note = EXCLUDED.note", (incident_id, tenant, who, (note or "")[:500]))
    commands.audit(c, None, tenant, v["host"] or "-", "incident_verdict_confirmed", who, {"incident_id": incident_id, "verdict_by": v["verdict_by"]})


def get(c, tenant, incident_id):
    return c.execute("SELECT verdict, verdict_by, verdict_at, verdict_note FROM incident_verdicts WHERE tenant_id = %s AND incident_id = %s",
                     (tenant, incident_id)).fetchone()


def label_row(r):
    """One incident verdict as the row shape learn_proposals.propose reads. Only an incident behind exactly one detection rule gives a
    per-rule label: with several rules, which one was wrong is unknown, so no rule is named."""
    rules = list(r.get("rules") or [])
    f = {"host": r.get("host") or "", "severity": r.get("severity") or "", "technique": r.get("technique_id") or "", "rules": rules}
    if len(rules) == 1:
        f["rule"] = rules[0]
    return {"tenant_id": r["tenant_id"], "features": f, "verdict": r["verdict"], "verdict_by": r["verdict_by"],
            "verdict_at": r["verdict_at"], "outcome_id": r["incident_id"]}


def learning_rows(c):
    """Every labelled case the loop may learn from: isolation outcomes with a verdict, plus incident verdicts. An incident that has BOTH an
    isolation outcome and an incident verdict counts once, through the outcome (its features carry the same rule)."""
    out = [dict(r) for r in c.execute("SELECT outcome_id, tenant_id, features, verdict, verdict_by, verdict_at, incident_id FROM response_outcomes "
                                      "WHERE verdict IN ('true_positive', 'false_positive')").fetchall()]
    seen = {r["incident_id"] for r in out if r.get("incident_id")}
    for r in c.execute("SELECT * FROM incident_verdicts WHERE verdict IN ('true_positive', 'false_positive')").fetchall():
        if r["incident_id"] not in seen:
            out.append(label_row(dict(r)))
    return out
