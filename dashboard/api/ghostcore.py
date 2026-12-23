"""Ghost Core read API for Ghost Command (blueprint 04: the frontend is a client of Ghost Core and never touches databases or agents).

New, versioned routes under /api/v2. The live channel authenticates with the Authorization header (never a token in the URL),
sends minimal envelopes (schema version, monotonic sequence, tenant, reference) and resumes from Last-Event-ID.
Tenant rule: a session sees only its own tenant's data. Platform operators have no access to tenant data; they get the operator
workspaces (federated overview, repair decisions) through explicit permissions. Nothing here reads an 'all tenants' view."""
import asyncio
import json
import time
import uuid
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

import authz

class Decision(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")
    note: str = Field("", max_length=300)


def require_customer_access(tenant, customer_id, operator_only=False):
    """Guard for routes that name a customer in the path or body. tenant is None for the operator session, else the session's own customer.
    A tenant may act only on itself, and never on operator-only actions such as erasure."""
    if tenant is None:
        return
    if operator_only or not customer_id or tenant != customer_id:
        raise HTTPException(403, "this action is not allowed for your account")
SCHEMA = 1


def _severity(score):
    return "critical" if score >= 90 else "high" if score >= 70 else "alert"


def _title(a):
    r = a.get("reasons")
    if isinstance(r, list) and r:
        return str(r[0])
    return str(a.get("type") or "alert")


def envelope(a, tenant, count=1):
    """The minimal live update. Detail is fetched through authorised Ghost Core routes, not streamed to every browser."""
    return {"v": SCHEMA, "seq": a.get("id", 0), "type": "alert", "tenant": tenant, "severity": _severity(a.get("score", 0)),
            "ref": {"alert_id": a.get("id", 0), "comm": a.get("comm", "")}, "title": _title(a), "score": a.get("score", 0),
            "ts": a.get("received_at", 0), "count": count}


async def stream_events(fetch, last_id, tenant, poll=2.0, heartbeat=15.0, max_loops=None):
    """Yields SSE text. Same-fingerprint alerts in one poll collapse to one envelope with a count."""
    seen, last_hb, loops = last_id, time.time(), 0
    yield "event: sync\ndata: %s\n\n" % json.dumps({"v": SCHEMA, "resumed_from": last_id, "ts": int(time.time())})
    while max_loops is None or loops < max_loops:
        loops += 1
        if time.time() - last_hb >= heartbeat:
            yield ": heartbeat %d\n\n" % int(time.time())
            last_hb = time.time()
        fresh = sorted((a for a in fetch() if a.get("id", 0) > seen), key=lambda a: a.get("id", 0))
        groups = defaultdict(list)
        for a in fresh:
            groups[(a.get("type", ""), a.get("comm", ""))].append(a)
        out = []
        for g in groups.values():
            rep = max(g, key=lambda a: a.get("score", 0))
            e = envelope(rep, tenant, len(g))
            e["seq"] = max(a.get("id", 0) for a in g)
            out.append(e)
        for e in sorted(out, key=lambda e: e["seq"]):
            seen = max(seen, e["seq"])
            yield "id: %d\nevent: %s\ndata: %s\n\n" % (e["seq"], e["severity"], json.dumps(e))
        # advance past everything seen, including members of collapsed groups
        if fresh:
            seen = max(seen, fresh[-1].get("id", 0))
        await asyncio.sleep(poll)


def _alert_event_ids(ch, rows, window=30):
    """alert_id -> id of the matching alert row in ClickHouse. The two stores number alerts differently, so match on what both hold:
    tenant, machine, pid, the rule title inside `reasons`, and the time (within `window` seconds; nearest wins). Never raises: no match is None."""
    out = {}
    if ch is None or not rows:
        return out
    by_tenant = {}
    for a in rows:
        if a.get("tenant_id") and a.get("ts") is not None:
            by_tenant.setdefault(a["tenant_id"], []).append(a)
    for tenant, alerts in by_tenant.items():
        try:
            times = [a["ts"].timestamp() for a in alerts]
            cands = ch.rows("SELECT id, pid, machine_id, reasons, received_at FROM ghost_events WHERE kind = 'alert' AND customer_id = {t:String} "
                            "AND received_dt BETWEEN toDateTime({lo:UInt32}) AND toDateTime({hi:UInt32}) LIMIT 5000",
                            {"t": tenant, "lo": max(int(min(times)) - window, 0), "hi": int(max(times)) + window + 30})
        except Exception:
            continue
        for a in alerts:
            at, best = a["ts"].timestamp(), None
            for cnd in cands:
                if str(cnd.get("machine_id")) != str(a.get("host")) or int(cnd.get("pid") or 0) != int(a.get("pid") or 0):
                    continue
                if not a.get("reason") or a["reason"] not in str(cnd.get("reasons") or ""):
                    continue
                d = abs(int(cnd.get("received_at") or 0) - at)
                if d <= window and (best is None or d < best[0]):
                    best = (d, int(cnd["id"]))
            if best:
                out[a["alert_id"]] = best[1]
    return out


def build_router(verify_session, pg, fetch_alerts, scope_alerts, poll=2.0, ch=None):
    import ghostgraph
    r = APIRouter(prefix="/api/v2")

    def tenant_of(s):
        return authz.tenant_of(s)                      # None for a platform operator

    def require_super(s):
        authz.require_platform(s, "federated:read")    # kept for older callers: operator workspaces need an explicit permission

    @r.get("/me")
    def me(s=Depends(verify_session)):
        t = tenant_of(s)
        return {"username": s.get("username"), "tenant": t, "role": "operator" if authz.is_platform(s) else "tenant"}

    @r.get("/alerts")
    def alerts(cursor: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=200), s=Depends(verify_session)):
        """Newest first. cursor = the smallest alert id already shown; the reply's next_cursor continues from there."""
        tn = authz.require_tenant(s, "alerts:read")
        rows = scope_alerts(fetch_alerts(500, tn), tn)
        rows = sorted(rows, key=lambda a: a.get("id", 0), reverse=True)
        if cursor:
            rows = [a for a in rows if a.get("id", 0) < cursor]
        page = rows[:limit]
        return {"items": page, "next_cursor": page[-1]["id"] if len(rows) > limit else None}

    @r.get("/stream")
    async def stream(request: Request, s=Depends(verify_session)):
        last = request.headers.get("last-event-id", "")
        t = authz.require_tenant(s, "alerts:read")
        def _stream_fetch():
            try:
                return scope_alerts(fetch_alerts(50, t), t)
            except Exception as ex:
                __import__("logging").getLogger("ghostcore").warning("alert stream: source unavailable (%s); no new alerts this poll", ex)
                return []
        return StreamingResponse(stream_events(_stream_fetch, int(last) if last.isdigit() else 0, t, poll=poll),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})

    @r.get("/endpoints")
    def endpoints(s=Depends(verify_session)):
        """Enrolled agents (the PostgreSQL inventory), scoped to the session's tenant."""
        t = authz.require_tenant(s, "endpoints:read")
        scope, args = (" WHERE tenant_id = %s", (t,))
        with pg() as c:
            rows = c.execute("SELECT tenant_id, endpoint_id, hostname, platform, agent_version, status, first_seen, last_seen FROM endpoints" + scope +
                             " ORDER BY last_seen DESC LIMIT 500", args).fetchall()
        return {"total": len(rows), "endpoints": rows}

    @r.get("/endpoints/{endpoint_id}/profile")
    def endpoint_profile(endpoint_id: str, tenant: str = Query(""), s=Depends(verify_session)):
        """Immune profile of one enrolled endpoint: its own recent activity, busiest processes, peers, alerts and new processes."""
        need_ch()
        tid = authz.require_tenant(s, "endpoints:read")   # always the session's own tenant; the query parameter is ignored
        with pg() as c:
            ep = c.execute("SELECT tenant_id, endpoint_id, hostname, platform, agent_version, status, first_seen, last_seen FROM endpoints "
                           "WHERE tenant_id = %s AND endpoint_id = %s", (tid, endpoint_id)).fetchone()
        if ep is None:
            raise HTTPException(404, "no such endpoint for your tenant")
        return {"endpoint": ep, "profile": ghostgraph.endpoint_profile(ch, tid, endpoint_id)}

    def scope(s, perm="alerts:read"):
        """The session's own tenant. Never None: Ghost Core has no 'all tenants' view of tenant data."""
        return authz.require_tenant(s, perm)

    def need_ch():
        if ch is None:
            raise HTTPException(503, "event store is not configured for this API")

    @r.get("/investigation/graph")
    def graph(alert_id: int = Query(..., ge=0), window: int = Query(120, ge=10, le=900), s=Depends(verify_session)):
        """Evidence graph around one alert: lineage, children, network peers and files. Every edge names its source event."""
        need_ch()
        g = ghostgraph.build_graph(ch, alert_id, tenant=scope(s), window=window)
        if g is None:
            raise HTTPException(404, "no such event for your tenant")
        return g

    @r.get("/investigation/timeline")
    def timeline(alert_id: int = Query(..., ge=0), window: int = Query(120, ge=10, le=900), s=Depends(verify_session)):
        need_ch()
        t = ghostgraph.build_timeline(ch, alert_id, tenant=scope(s), window=window)
        if t is None:
            raise HTTPException(404, "no such event for your tenant")
        return t

    @r.get("/events/{event_id}")
    def event(event_id: int, s=Depends(verify_session)):
        need_ch()
        e = ghostgraph.get_event(ch, event_id, scope(s))
        if e is None:
            raise HTTPException(404, "no such event for your tenant")
        return e

    @r.get("/incidents/{incident_id}/alerts")
    def incident_alerts(incident_id: str, s=Depends(verify_session)):
        """The alerts that make up an incident, strongest evidence first (PostgreSQL, tenant scoped)."""
        t = scope(s, "incidents:read")
        with pg() as c:
            rows = c.execute("SELECT alert_id, tenant_id, source, severity, ts, pid, host, comm, reason, event_type FROM alerts WHERE incident_id = %s "
                             "AND (%s::text IS NULL OR tenant_id = %s) ORDER BY ts DESC LIMIT 200", (incident_id, t, t)).fetchall()
        ids = _alert_event_ids(ch, rows)
        for a in rows:
            a["event_id"] = ids.get(a["alert_id"])      # the ClickHouse id of the stored alert row (the evidence graph's focus); None when no row matches
        return {"total": len(rows), "alerts": rows}

    @r.get("/fl/overview")
    def fl_overview(s=Depends(verify_session)):
        """Collective Intelligence: participants, model versions, rounds, privacy ledger, refusals. No keys, no parameters, no telemetry."""
        authz.require_platform(s, "federated:read")
        with pg() as c:
            q = lambda sql: c.execute(sql).fetchall()
            clients = q("SELECT client_id, tenant_id, status, registered_at FROM fl_clients ORDER BY client_id")
            models = q("SELECT model_version, left(params_sha256, 16) AS sha, reference_version, signer, round_id, created_at FROM fl_models ORDER BY model_version DESC")
            rounds = q("SELECT r.round_id, r.state, r.reason, r.base_version, r.opened_at, r.closed_at, r.spec->>'min_clients' AS min_clients, "
                       "(SELECT count(*) FROM fl_updates u WHERE u.round_id = r.round_id) AS updates, r.result->>'new_version' AS new_version, "
                       "r.result->>'privacy' AS privacy FROM fl_rounds r ORDER BY r.round_id DESC LIMIT 50")
            attest = q("SELECT u.round_id, u.client_id, u.n_samples, u.trust, u.received_at, left(u.signature, 16) AS sig FROM fl_updates u "
                       "ORDER BY u.round_id DESC, u.client_id LIMIT 200")
            privacy = q("SELECT round_id, mode, epsilon, delta, cohort, cumulative_epsilon FROM fl_privacy ORDER BY round_id DESC LIMIT 50")
            refusals = q("SELECT at, event, round_id, client_id, detail->>'reason' AS why FROM fl_events "
                         "WHERE event IN ('update_refused', 'identity_mismatch') ORDER BY event_id DESC LIMIT 50")
        return {"clients": clients, "models": models, "rounds": rounds, "attestations": attest, "privacy": privacy, "refusals": refusals}

    @r.get("/healing/overview")
    def healing(s=Depends(verify_session)):
        """Autonomous Defence: repair history with stage witnesses, circuit breakers, capsule inventory. Read-only."""
        if authz.is_platform(s):                       # GCRF operations: an explicit platform permission, not an all-tenants account
            authz.require_platform(s, "healing:operate")
            scope, args = "", ()
        else:
            scope, args = (" WHERE tenant_id = %s", (authz.require_tenant(s, "incidents:read"),))
        with pg() as c:
            rec = c.execute("SELECT recovery_id::text AS recovery_id, tenant_id, resource, capsule_id, capsule_version, state, attempt, simulated, approved_by, "
                            "reason, started_at, finished_at, time_to_recovery_s, stages, fingerprint FROM gcrf_recoveries" + scope +
                            " ORDER BY started_at DESC LIMIT 100", args).fetchall()
            breakers = c.execute("SELECT capsule_id, state, failures, opened_at FROM gcrf_breakers ORDER BY capsule_id").fetchall()
            capsules = c.execute("SELECT capsule_id, version, signer, published_at, revoked FROM gcrf_capsules ORDER BY capsule_id, published_at DESC").fetchall()
        if scope:                                      # a tenant sees breaker/capsule state only for capsules used in its own recoveries
            mine = {x["capsule_id"] for x in rec}
            breakers = [b for b in breakers if b["capsule_id"] in mine]
            capsules = [b for b in capsules if b["capsule_id"] in mine]
        return {"recoveries": rec, "breakers": breakers, "capsules": capsules,
                "awaiting_approval": [x for x in rec if x["state"] == "awaiting_approval"]}

    @r.get("/compliance/overview")
    def compliance(s=Depends(verify_session)):
        """DPDP view: current consent per purpose, breach-notification deadlines, erasure history. Read-only; tenant sessions see their own customer only."""
        t = authz.require_tenant(s, "audit:read")
        w, a = (" WHERE customer_id = %s", (t,))
        with pg() as c:
            consents = c.execute(
                "SELECT customer_id, entity, purpose, granted_at, expires_at, revoked_at, CASE WHEN NOT granted THEN 'denied' WHEN revoked_at IS NOT NULL THEN 'revoked' "
                "WHEN expires_at IS NOT NULL AND expires_at < now() THEN 'expired' ELSE 'active' END AS state FROM ("
                "SELECT DISTINCT ON (customer_id, entity, purpose) * FROM consent_records" + w +
                " ORDER BY customer_id, entity, purpose, granted_at DESC) x ORDER BY customer_id, purpose, entity LIMIT 500", a).fetchall()
            breaches = c.execute(
                "SELECT breach_id, incident_id, customer_id, dpo_email, severity, summary, detected_at, notification_due, notified_at, "
                "CASE WHEN notified THEN 'notified' WHEN notification_due < now() THEN 'overdue' WHEN notification_due < now() + interval '12 hours' THEN 'due_soon' ELSE 'pending' END AS status, "
                "EXTRACT(EPOCH FROM notification_due - now())::float8 AS seconds_left FROM breach_records" + w + " ORDER BY detected_at DESC LIMIT 200", a).fetchall()
            erasures = c.execute("SELECT erasure_id, customer_id, requested_at, completed_at, rows_deleted, status, detail FROM erasure_records" + w +
                                 " ORDER BY requested_at DESC LIMIT 100", a).fetchall()
        counts = {}
        for b in breaches:
            counts[b["status"]] = counts.get(b["status"], 0) + 1
        return {"consents": consents, "breaches": breaches, "breach_counts": counts, "erasures": erasures,
                "known_gaps": ["Erasure is started by an operator through the API and is not offered from this screen. Each record below lists what it removed and what it cannot reach."]}

    @r.post("/healing/recoveries/{recovery_id}/decision")
    def decide(recovery_id: str, body: Decision, s=Depends(verify_session)):
        """A human decision on a repair that stopped at awaiting_approval. The dashboard only records the decision; the GCRF service
        resumes approved repairs and signs and sends the commands itself (policy, audit and revocation checks apply as for any repair).
        Operator-only for now: repairs run with Ghost Layer's command key."""
        authz.require_platform(s, "healing:operate")
        try:
            rid = str(uuid.UUID(recovery_id))
        except ValueError:
            raise HTTPException(422, "invalid recovery id")
        who = s.get("username") or "operator"
        with pg() as c:
            if body.decision == "approve":
                # two-person rule: the first operator opens a pending approval, a DIFFERENT operator with approvals:decide completes it
                import sys as _sys
                if "/app/db" not in _sys.path:
                    _sys.path.insert(0, "/app/db")
                import repair_approval
                row = c.execute("SELECT tenant_id, state FROM gcrf_recoveries WHERE recovery_id = %s FOR UPDATE", (rid,)).fetchone()
                if not row or row["state"] != "awaiting_approval":
                    raise HTTPException(409, "this repair is no longer awaiting approval")
                uid = s.get("user_id")
                try:
                    pend = repair_approval.pending(c, rid)
                    if pend is None:
                        repair_approval.first_approval(c, row["tenant_id"], rid, uid)
                        return {"recovery_id": rid, "state": "awaiting_second_approver", "first_approver": who,
                                "needs": "a different platform operator with the approvals:decide permission"}
                    repair_approval.second_approval(c, pend["approval_id"], uid)
                except ValueError as ex:
                    raise HTTPException(409, str(ex))
                who = "%s + %s" % (pend["requested_by_name"], who)
                n = c.execute("UPDATE gcrf_recoveries SET state = 'approved', approved_by = %s WHERE recovery_id = %s AND state = 'awaiting_approval'", (who, rid)).rowcount
            else:
                import sys as _sys
                if "/app/db" not in _sys.path:
                    _sys.path.insert(0, "/app/db")
                import repair_approval
                repair_approval.cancel(c, rid, s.get("user_id"))
                why = ("rejected by %s" % who) + (": " + body.note.strip() if body.note.strip() else "")
                n = c.execute("UPDATE gcrf_recoveries SET state = 'aborted', approved_by = %s, reason = %s, finished_at = now() "
                              "WHERE recovery_id = %s AND state = 'awaiting_approval'", (who, why, rid)).rowcount
        if n != 1:
            raise HTTPException(409, "this repair is no longer awaiting approval")
        return {"recovery_id": rid, "state": "approved" if body.decision == "approve" else "aborted", "decided_by": who}

    import deception
    deception.register(r, verify_session, ch)
    import neuromorphic
    neuromorphic.register(r, verify_session)
    import provenance
    provenance.register(r, verify_session, pg)
    return r
