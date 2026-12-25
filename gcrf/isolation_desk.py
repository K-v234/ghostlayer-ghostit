"""Isolation desk: no machine is isolated until a named human approves a recorded proposal.
  propose            incident bridge (open incidents at or above GCRF_PROPOSE_SEVERITY, default critical), the GCRF engine (a compromise
                     diagnosis) or an operator creates a PENDING proposal. Nothing is sent to an agent.
  approve / deny     a human other than the requester decides; approval is refused when the tenant's command policy does not allow
                     isolate_network, or when the proposal has expired (GCRF_PROPOSAL_TTL_S, default 3600).
  execute_approved   GCRF takes the endpoint's repair lease and runs EndpointAdapter.isolate (signed command, fencing token, witnesses).
                     In simulation mode the approved proposal is recorded as 'simulated' and nothing is sent.
The proposal row links cause, approver, recovery transaction and result."""
import logging
import os
import uuid

from psycopg.types.json import Jsonb

import ghostit_db as G
from control import commands

from . import history, killswitch, outcomes, store
from .engine import Ctx, Diagnosis

log = logging.getLogger("gcrf.desk")
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
OPEN = ("pending", "approved", "executing")


class DeskError(Exception):
    pass


def _ttl():
    return int(os.environ.get("GCRF_PROPOSAL_TTL_S", "3600"))


def _min_severity():
    s = os.environ.get("GCRF_PROPOSE_SEVERITY", "critical").strip().lower()
    return s if s in SEV_ORDER else "critical"


def _incident_rules(c, incident_id):
    """The detection rules behind an incident's alerts (alerts.comm is 'detection:<RULE>'), most frequent first, at most 8."""
    rows = c.execute("SELECT comm, count(*) n FROM alerts WHERE incident_id = %s AND comm LIKE 'detection:%%' GROUP BY comm ORDER BY n DESC, comm LIMIT 8",
                     (incident_id,)).fetchall()
    return [r["comm"].split(":", 1)[1] for r in rows if r["comm"].split(":", 1)[1]]


def propose(tenant, endpoint, requested_by, reason, source, evidence=None, incident_id=None, severity="", ttl_s=None):
    """(proposal_id, created). An endpoint with an open proposal, or an incident that already has one, returns that one with created False."""
    if not requested_by:
        raise DeskError("requested_by is required")
    with G.connect() as c:
        ep = c.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
        if ep is None:
            raise DeskError("unknown endpoint %s/%s" % (tenant, endpoint))
        if ep["status"] != "active":
            raise DeskError("endpoint is %s" % ep["status"])
        evidence = dict(evidence or {})
        if "history" not in evidence:
            try:
                evidence["history"] = history.advise(c, tenant, endpoint, evidence.get("technique"))
            except Exception as e:      # history is advice: it must never stop a proposal
                log.warning("history unavailable for %s/%s: %s", tenant, endpoint, e)
        row = c.execute(
            "INSERT INTO isolation_proposals (tenant_id, endpoint_id, incident_id, source, severity, reason, evidence, requested_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now() + make_interval(secs => %s)) ON CONFLICT DO NOTHING RETURNING proposal_id",
            (tenant, endpoint, incident_id, source, severity, reason[:500], Jsonb(evidence or {}), requested_by,
             float(ttl_s or _ttl()))).fetchone()
        if row is not None:
            outcomes.open_case(c, row["proposal_id"], tenant, endpoint, incident_id, source, severity, evidence)
            commands.audit(c, None, tenant, endpoint, "isolation_proposed", requested_by,
                           {"proposal_id": str(row["proposal_id"]), "source": source, "incident_id": incident_id, "reason": reason[:200]})
            return str(row["proposal_id"]), True
        old = c.execute("SELECT proposal_id FROM isolation_proposals WHERE tenant_id = %s AND endpoint_id = %s AND status = ANY(%s)",
                        (tenant, endpoint, list(OPEN))).fetchone()
        if old is None and incident_id:
            old = c.execute("SELECT proposal_id FROM isolation_proposals WHERE incident_id = %s", (incident_id,)).fetchone()
        return (str(old["proposal_id"]) if old else ""), False


def _get(c, pid):
    try:
        uuid.UUID(str(pid))
    except ValueError:
        raise DeskError("not a proposal id: %r" % pid)
    p = c.execute("SELECT * FROM isolation_proposals WHERE proposal_id = %s", (pid,)).fetchone()
    if p is None:
        raise DeskError("no such proposal")
    return p


def approve(pid, who, note=""):
    if not who:
        raise DeskError("the approver's name is required")
    with G.connect() as c:
        p = _get(c, pid)
        if p["status"] != "pending":
            raise DeskError("proposal is %s, not pending" % p["status"])
        if who == p["requested_by"]:
            raise DeskError("the requester of an isolation cannot approve it")
        if c.execute("SELECT now() >= %s AS gone", (p["expires_at"],)).fetchone()["gone"]:
            c.execute("UPDATE isolation_proposals SET status = 'expired', finished_at = now() WHERE proposal_id = %s AND status = 'pending'", (pid,))
            outcomes.sync_closed(c)
            c.commit()
            raise DeskError("proposal has expired")
        allowed, _ = commands.effective_policy(c, p["tenant_id"])
        if "isolate_network" not in allowed:
            raise DeskError("the tenant's command policy does not allow isolate_network")
        n = c.execute("UPDATE isolation_proposals SET status = 'approved', decided_by = %s, decided_at = now(), decision_note = %s "
                      "WHERE proposal_id = %s AND status = 'pending' AND expires_at > now()", (who, note[:500], pid)).rowcount
        if n != 1:
            raise DeskError("proposal could not be approved (state changed)")
        outcomes.decide(c, pid, "isolate", who)
        commands.audit(c, None, p["tenant_id"], p["endpoint_id"], "isolation_approved", who, {"proposal_id": str(pid), "note": note[:200]})


def deny(pid, who, note=""):
    if not who:
        raise DeskError("the name of the person denying is required")
    with G.connect() as c:
        p = _get(c, pid)
        n = c.execute("UPDATE isolation_proposals SET status = 'denied', decided_by = %s, decided_at = now(), decision_note = %s, finished_at = now() "
                      "WHERE proposal_id = %s AND status = 'pending'", (who, note[:500], pid)).rowcount
        if n != 1:
            raise DeskError("proposal is %s, not pending" % p["status"])
        outcomes.decide(c, pid, "deny", who)
        commands.audit(c, None, p["tenant_id"], p["endpoint_id"], "isolation_denied", who, {"proposal_id": str(pid), "note": note[:200]})


def listing(limit=20, status=None):
    with G.connect() as c:
        q, par = "SELECT * FROM isolation_proposals", []
        if status:
            q += " WHERE status = %s"; par.append(status)
        return c.execute(q + " ORDER BY created_at DESC LIMIT %s", par + [limit]).fetchall()


def expire():
    """Pending proposals past their time, and pending ones whose incident has been closed."""
    with G.connect() as c:
        a = c.execute("UPDATE isolation_proposals SET status = 'expired', finished_at = now() WHERE status = 'pending' AND expires_at <= now()").rowcount
        b = c.execute("UPDATE isolation_proposals SET status = 'cancelled', finished_at = now(), decision_note = 'incident closed' "
                      "WHERE status = 'pending' AND incident_id IN (SELECT incident_id FROM incidents WHERE closed)").rowcount
        outcomes.sync_closed(c)
    return a + b


def propose_from_incidents(limit=20):
    sevs = SEV_ORDER[SEV_ORDER.index(_min_severity()):]
    with G.connect() as c:
        rows = c.execute(
            "SELECT i.*, e.endpoint_id FROM incidents i JOIN endpoints e ON e.tenant_id = i.tenant_id AND (e.hostname = i.host OR e.endpoint_id = i.host) "
            "WHERE NOT i.closed AND i.severity = ANY(%s) AND e.status = 'active' AND i.created_at > now() - interval '1 day' "
            "AND NOT EXISTS (SELECT 1 FROM isolation_proposals p WHERE p.incident_id = i.incident_id) ORDER BY i.created_at LIMIT %s",
            (sevs, limit * 4)).fetchall()
    by = {}
    for r in rows:
        by.setdefault(r["incident_id"], []).append(r)
    made = 0
    for iid, rs in by.items():
        if len(rs) != 1:
            log.warning("incident %s: host %r maps to %d endpoints, no proposal made", iid, rs[0]["host"], len(rs))
            continue
        r = rs[0]
        ev = {"tactic": r["tactic_id"], "technique": r["technique_id"], "alert_count": r["alert_count"], "confidence": r["confidence"],
              "sources": r["sources"], "summary": (r["summary"] or "")[:500], "host": r["host"]}
        try:
            with G.connect() as c:
                rules = _incident_rules(c, iid)
            if rules:
                ev["rules"] = rules
                if len(rules) == 1:       # the learning loop only learns from cases that one rule explains
                    ev["rule"] = rules[0]
        except Exception as e:
            log.warning("incident %s: could not read its rules (%s)", iid[:8], e)
        try:
            with G.connect() as c:
                h = history.advise(c, r["tenant_id"], r["endpoint_id"], r["technique_id"])
                if h["advice"] == history.NOISY and history.suppression_enabled():
                    if not history.withheld_before(c, iid):
                        commands.audit(c, None, r["tenant_id"], r["endpoint_id"], "isolation_withheld_by_history", "gcrf-incident-bridge",
                                       {"incident_id": iid, "technique": r["technique_id"], "history": h})
                        log.warning("incident %s: isolation proposal withheld by history: %s", iid[:8], h["note"])
                    continue
            ev["history"] = h
        except Exception as e:
            log.warning("incident %s: history check failed (%s), proposing without it", iid[:8], e)
        try:
            _, created = propose(r["tenant_id"], r["endpoint_id"], "gcrf-incident-bridge", "incident %s (%s, %s)" % (iid[:8], r["severity"], r["technique_id"]),
                                 "incident", evidence=ev, incident_id=iid, severity=r["severity"])
        except DeskError as e:
            log.warning("incident %s: %s", iid, e)
            continue
        if created:
            made += 1
            log.critical("GCRF: isolation of %s/%s proposed for incident %s: awaiting an operator's approval", r["tenant_id"], r["endpoint_id"], iid[:8])
    return made


def _finish(pid, status, result, rid=None):
    with G.connect() as c:
        c.execute("UPDATE isolation_proposals SET status = %s, result = %s, recovery_id = COALESCE(%s, recovery_id), finished_at = now() WHERE proposal_id = %s",
                  (status, Jsonb(result), rid, pid))
        outcomes.executed(c, pid, status, result, rid, (result or {}).get("fencing_token"))


def execute_approved(adapters, simulate):
    """adapters: {'endpoint:T/E': (tenant, adapter)}. Returns the number of proposals handled."""
    with G.connect() as c:
        ids = [str(r["proposal_id"]) for r in c.execute("SELECT proposal_id FROM isolation_proposals WHERE status = 'approved' ORDER BY created_at").fetchall()]
    done = 0
    for pid in ids:
        with G.connect() as c:
            p = c.execute("UPDATE isolation_proposals SET status = 'executing' WHERE proposal_id = %s AND status = 'approved' RETURNING *", (pid,)).fetchone()
        if p is None:
            continue
        done += 1
        resource = "endpoint:%s/%s" % (p["tenant_id"], p["endpoint_id"])
        pair = adapters.get(resource)
        if pair is None:
            _finish(pid, "failed", {"error": "no adapter is configured for %s" % resource})
            continue
        killed, kill_why = killswitch.blocked(p["tenant_id"], resource)
        if simulate or killed:
            _finish(pid, "simulated", {"note": ("kill switch: " + kill_why) if killed and not simulate else "simulation: approved, nothing was sent to the agent"})
            log.critical("GCRF (simulation) would isolate %s on the approval of %s", resource, p["decided_by"])
            continue
        adapter = pair[1]
        holder = "desk-%s" % uuid.uuid4().hex[:8]
        token = store.acquire_lease(resource, holder, 60)
        if token is None:
            with G.connect() as c:                       # another controller is working on this endpoint: try again next cycle
                c.execute("UPDATE isolation_proposals SET status = 'approved' WHERE proposal_id = %s", (pid,))
            done -= 1
            continue
        rid = store.new_recovery(p["tenant_id"], resource, None, {"proposal": str(pid), "incident": p["incident_id"], "source": p["source"]}, False,
                                 state="running", reason="isolation approved by %s" % p["decided_by"])
        try:
            store.log_stage(rid, 1, "operator_approved", True, {"proposal_id": str(pid), "approved_by": p["decided_by"], "note": p["decision_note"]}, token=token)
            ctx = Ctx(rid, p["tenant_id"], resource, {"capsule_id": None}, holder, token, {}, Diagnosis("compromise"))
            ok = bool(adapter.isolate(ctx))
            store.log_stage(rid, 8, "isolate", ok, {"evidence_preserved": ok})
            store.finish(rid, "isolated" if ok else "escalated", "isolation approved by %s" % p["decided_by"])
            _finish(pid, "executed" if ok else "failed", {"isolated": ok, "fencing_token": token}, rid)
            log.critical("GCRF isolated %s on the approval of %s", resource, p["decided_by"])
        except Exception as e:
            store.log_stage(rid, 8, "isolate", False, {"error": str(e)[:300]})
            store.finish(rid, "escalated", "isolation approved by %s but FAILED: %s" % (p["decided_by"], str(e)[:200]))
            _finish(pid, "failed", {"error": "%s: %s" % (type(e).__name__, str(e)[:300])}, rid)
            log.critical("GCRF could NOT isolate %s (approved by %s): %s: escalate to a human", resource, p["decided_by"], e)
        finally:
            store.release_lease(resource, holder, token)
    return done


_AUTONOMY = None


def _autonomy_cycle():
    """Signed, bounded self-approval (gcrf/autonomy.py); off unless GCRF_AUTONOMY=on and a policy file exists."""
    global _AUTONOMY
    from . import autonomy
    if not autonomy.enabled() or not os.environ.get("GCRF_AUTONOMY_FILE"):
        return 0
    if _AUTONOMY is None:
        _AUTONOMY = autonomy.Policy(os.environ["GCRF_AUTONOMY_FILE"], os.environ.get("GCRF_AUTONOMY_TRUST", "/etc/ghostit/autonomy_trust.json"),
                                    os.environ.get("GCRF_AUTONOMY_STATE", os.environ["GCRF_AUTONOMY_FILE"] + ".serial"))
    import sys
    return autonomy.cycle(_AUTONOMY, sys.modules[__name__], G.connect)


def cycle(adapters, simulate):
    expire()
    propose_from_incidents()
    _autonomy_cycle()
    return execute_approved(adapters, simulate)
