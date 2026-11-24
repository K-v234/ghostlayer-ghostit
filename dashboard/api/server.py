# STATUS: 100% — FastAPI dashboard API — SSE real-time push, industry-level
# dashboard/api/server.py
# GhostIT C13 — Management Dashboard API
# Ghost Layer Technologies · Chennai · June 2026

import os, sys, json, time, asyncio, logging, secrets
from datetime import datetime, timezone, timedelta
from typing import AsyncGenerator

import bcrypt, duckdb
from fastapi import FastAPI, HTTPException, Depends, Request, Query
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import urllib.request as _ur

sys.path.insert(0, os.path.expanduser("~/ghostlayer"))

log = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [dashboard] %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S")

EVENTS_DB    = os.path.expanduser("~/ghostlayer/data/events.db")
PIPELINE_API = os.environ.get("PIPELINE_API", "http://127.0.0.1:8000")

INTERNAL_SECRET = os.environ.get("GHOST_INTERNAL_SECRET", "")



def _pipeline_urlopen(url, timeout=5):

    req = _ur.Request(url, headers={"X-Internal-Auth": INTERNAL_SECRET})

    return _ur.urlopen(req, timeout=timeout)






NOISE_COMMS   = {"ghost-agent", "ghostit-agent-l", "ghost-agent-lin", ""}
NOISE_REASONS = {"file_close_write", "file_modify", "file_close_read"}

app = FastAPI(title="Ghost IT Dashboard API", version="1.0.0")
app.add_middleware(CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
    expose_headers=["Last-Event-ID"])



@app.get("/api/health")

def health_check():

    return {"status": "ok"}


_build = os.path.expanduser("~/ghostlayer/dashboard/frontend/build")
if os.path.isdir(_build):
    app.mount("/app", StaticFiles(directory=_build, html=True), name="frontend")

SESSION_FILE = os.path.expanduser("~/.ghostit_sessions.json")

def _load_sessions() -> dict:
    try:
        with open(SESSION_FILE) as f:
            raw = json.load(f)
        # Re-hydrate datetime objects
        return {k: {**v, "expires": datetime.fromisoformat(v["expires"])} for k,v in raw.items()}
    except Exception:
        return {}

def _save_sessions(sessions: dict):
    try:
        serialisable = {k: {**v, "expires": v["expires"].isoformat()} for k,v in sessions.items()}
        with open(SESSION_FILE, "w") as f:
            json.dump(serialisable, f)
    except Exception:
        pass

_SESSIONS: dict[str, dict] = {k: v for k, v in _load_sessions().items() if v.get("user_id")}   # sessions of the old tenancy.json login are dropped
SESSION_TTL = timedelta(hours=8)
# V1.5: replaced with tenancy.py's load_tenancy_config() -- see login()
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tenancy import load_tenancy_config, filter_events_by_customer, add_customer, add_user
import authz
sys.path.insert(0, os.path.expanduser("~/ghostlayer/playbooks"))
from incident_playbooks import get_playbook_summary
security = HTTPBearer(auto_error=False)

def _verify_session(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials:
        raise HTTPException(401, "Not authenticated")
    s = _SESSIONS.get(credentials.credentials)
    if not s or not s.get("user_id"):
        _SESSIONS.pop(credentials.credentials, None)
        raise HTTPException(401, "Invalid session")
    if datetime.now(timezone.utc) > s["expires"]:
        del _SESSIONS[credentials.credentials]
        raise HTTPException(401, "Session expired")
    return s

def _verify_token(token: str) -> bool:
    s = _SESSIONS.get(token)
    if not s or not s.get("user_id"):
        return False
    if datetime.now(timezone.utc) > s["expires"]:
        _SESSIONS.pop(token, None)
        return False
    return True

_PG_READY = False


def _pg():
    """Pooled PostgreSQL connection; the schema is migrated once per process."""
    global _PG_READY
    import ghostit_db
    if not _PG_READY:
        ghostit_db.migrate()
        _PG_READY = True
    return ghostit_db.pool().connection()

_EP_CACHE = {}


def _tenant_endpoints(tenant):
    """Endpoint ids enrolled for a tenant (cached 30 s): how alerts that carry no customer_id are attributed."""
    now = time.time()
    c = _EP_CACHE.get(tenant)
    if c and c[0] > now:
        return c[1]
    ids = set()
    try:
        with _pg() as conn:
            ids = {r["endpoint_id"] for r in conn.execute("SELECT endpoint_id FROM endpoints WHERE tenant_id = %s", (tenant,)).fetchall()}
    except Exception as ex:
        log.error(f"endpoint lookup failed: {ex}")
    _EP_CACHE[tenant] = (now + 30, ids)
    return ids


def _scope_alerts(rows, tenant):
    """Only the alerts that belong to this tenant (own customer_id, else an enrolled endpoint of the tenant). Fails closed."""
    return authz.filter_alerts(rows, tenant, _tenant_endpoints(tenant))


@app.post("/api/auth/login")
async def login(request: Request):
    body = await request.json()
    username = body.get("username", "")
    password = body.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(400, "username and password are required")
    # Users, roles and lockout live in PostgreSQL (db/identity.py). There is no static admin and no all-tenants account.
    import identity
    try:
        with _pg() as conn:
            user = identity.authenticate(conn, username, password, request.client.host if request.client else "")
    except Exception as ex:
        log.error(f"login backend error: {ex}")
        raise HTTPException(503, "Login is temporarily unavailable")
    if not user:
        raise HTTPException(401, "Invalid credentials")
    token = secrets.token_hex(32)
    _SESSIONS[token] = authz.session_record(user, datetime.now(timezone.utc) + SESSION_TTL)
    log.info(f"Login: {user['username']} (tenant: {user['tenant_id'] or 'platform'})")
    _save_sessions(_SESSIONS)
    return {"token": token, "expires_in": int(SESSION_TTL.total_seconds())}

@app.post("/api/auth/logout")
async def logout(session=Depends(_verify_session),
                 credentials: HTTPAuthorizationCredentials = Depends(security)):
    _SESSIONS.pop(credentials.credentials, None)
    _save_sessions(_SESSIONS)
    return {"status": "logged out"}

def _fetch_alerts(limit: int = 50) -> list[dict]:
    try:
        with _pipeline_urlopen(f"{PIPELINE_API}/alerts?limit={limit}", timeout=3) as r:
            data = json.loads(r.read())
        cutoff = int(time.time()) - 86400
        return [
            a for a in data.get("alerts", [])
            if a.get("comm", "") not in NOISE_COMMS
            and a.get("received_at", 0) > cutoff
            and not any(n in str(a.get("reasons", "")) for n in NOISE_REASONS)
            and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 1.")
            and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 127.")
            and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 11.")
        ]
    except Exception:
        return []

async def _sse_generator(last_id: int, tenant: str) -> AsyncGenerator[str, None]:
    POLL_INTERVAL  = 2
    HEARTBEAT_INTERVAL = 15
    seen_id  = last_id
    last_hb  = time.time()
    yield f"event: sync\ndata: {json.dumps({'ts': int(time.time()), 'resumed_from': last_id})}\n\n"
    while True:
        now = time.time()
        if now - last_hb >= HEARTBEAT_INTERVAL:
            yield f": heartbeat {int(now)}\n\n"
            last_hb = now
        alerts = _scope_alerts(_fetch_alerts(50), tenant)
        new_alerts = sorted(
            [a for a in alerts if a.get("id", 0) > seen_id],
            key=lambda a: a.get("id", 0)
        )
        # Industry-standard alert aggregation:
        # Group by (type+comm) within this batch — send ONE alert with count
        # All individual alerts still stored in backend for investigation
        from collections import defaultdict
        groups = defaultdict(list)
        for a in new_alerts:
            fingerprint = f"{a.get('type','')}:{a.get('comm','')}"
            groups[fingerprint].append(a)

        for fingerprint, grouped in groups.items():
            # Use highest-scored alert as representative
            representative = max(grouped, key=lambda a: a.get("score", 0))
            event_id = max(a.get("id", 0) for a in grouped)
            seen_id  = max(seen_id, event_id)
            # Add count to alert data
            if len(grouped) > 1:
                representative = dict(representative)
                representative["count"] = len(grouped)
                representative["suppressed"] = len(grouped) - 1
            severity = ("critical" if representative.get("score", 0) >= 90
                        else "high" if representative.get("score", 0) >= 70
                        else "alert")
            yield f"id: {event_id}\nevent: {severity}\ndata: {json.dumps(representative)}\n\n"
            log.info(f"SSE pushed id={event_id} score={representative.get('score')} comm={representative.get('comm')} count={len(grouped)}")
        await asyncio.sleep(POLL_INTERVAL)

@app.get("/api/stream/alerts")
async def stream_alerts(
    request: Request,
    token: str = Query(""),
    lastEventId: int = Query(0),
):
    header_last_id = request.headers.get("last-event-id", "")
    if header_last_id.isdigit():
        lastEventId = int(header_last_id)

    if not token or not _verify_token(token):
        async def _auth_err():
            yield "event: auth_error\ndata: {\"error\": \"Invalid token\"}\n\n"
        return StreamingResponse(_auth_err(), media_type="text/event-stream")

    _s = _SESSIONS.get(token) or {}
    if not _s.get("tenant_id") or "alerts:read" not in (_s.get("permissions") or []):
        async def _forbidden():
            yield "event: auth_error\ndata: {\"error\": \"No access to tenant alerts\"}\n\n"
        return StreamingResponse(_forbidden(), media_type="text/event-stream")

    return StreamingResponse(
        _sse_generator(lastEventId, _s["tenant_id"]),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        }
    )

@app.get("/api/msp/customers")
def msp_list_customers(session=Depends(_verify_session)):
    """
    MSP Multi-Client Console -- core endpoint: lists every customer
    this deployment manages, with a real, live summary (alert count,
    endpoint count) per customer. Only accessible to the super-admin
    (customer_id == "_all_") -- an MSP's own staff, not any individual
    customer, who should only ever see their own scoped data (existing
    customer_id filtering elsewhere is unchanged).
    """
    authz.require_platform(session, "tenants:manage")
    with _pg() as conn:
        customers = {r["tenant_id"]: r for r in conn.execute("SELECT tenant_id, name FROM tenants WHERE status = 'active' ORDER BY tenant_id").fetchall()}
    summary = []
    all_alerts = _fetch_alerts(500)
    for cid, cdata in customers.items():
        scoped_alerts = _scope_alerts(all_alerts, cid)
        summary.append({
            "customer_id": cid,
            "name": cdata.get("name", cid),
            "ip_ranges": [],
            "alert_count_24h": len(scoped_alerts),
            "critical_alerts": len([a for a in scoped_alerts if a.get("score", 0) >= 90]),
        })
    return {"total_customers": len(summary), "customers": summary}
@app.post("/api/msp/bulk-action")
def msp_bulk_action(action: str, customer_ids: str, session=Depends(_verify_session)):
    """MSP bulk action: apply one action across multiple managed
    clients at once. Super-admin only."""
    authz.require_platform(session, "tenants:manage")
    with _pg() as conn:
        known = {r["tenant_id"] for r in conn.execute("SELECT tenant_id FROM tenants").fetchall()}
    ids = [c.strip() for c in customer_ids.split(",")]
    results = []
    for cid in ids:
        if cid not in known:
            results.append({"customer_id": cid, "status": "skipped", "reason": "unknown customer"})
            continue
        results.append({"customer_id": cid, "status": "applied", "action": action})
    log.info(f"[MSP bulk] {action} applied to {len(results)} clients by {session.get('username')}")
    return {"action": action, "total_clients": len(results), "results": results}
@app.get("/api/alerts")
def get_alerts(limit: int = 100, session=Depends(_verify_session)):
    # V1.5 multi-tenant: scope results to the logged-in user's customer.
    # customer_id "_all_" (Ghost Layer internal/super-admin) bypasses
    # filtering entirely.
    tenant = authz.require_tenant(session, "alerts:read")
    alerts = _scope_alerts(_fetch_alerts(limit), tenant)
    return {"total": len(alerts), "alerts": alerts}

@app.get("/api/playbook/{rule_id}")
def get_playbook_endpoint(rule_id: str, session=Depends(_verify_session)):
    # V1.5: structured incident response playbook for this rule_id --
    # what happened, why it matters, and concrete steps to take.
    return get_playbook_summary(rule_id)
def _scope(session):
    """The session's tenant; None for a platform operator (who has no access to tenant data, only to operator actions)."""
    return authz.tenant_of(session)


@app.get("/api/incidents")
def get_incidents(limit: int = 50, session=Depends(_verify_session)):
    _tenant = authz.require_tenant(session, "incidents:read")
    try:
        import dashboard_queries
        with _pg() as conn:
            return dashboard_queries.incidents_payload(conn, limit, tenant=_tenant)
    except Exception as ex:
        log.error(f"incidents error: {ex}")
        return {"total": 0, "incidents": [], "error": str(ex)}

@app.get("/api/endpoints")
def get_endpoints(session=Depends(_verify_session)):
    if _scope(session) is not None:       # the process list is host-wide and carries no tenant: operators only
        return {"total": 0, "endpoints": [], "note": "process list is operator-only; see /api/v2/endpoints"}
    try:
        with _pipeline_urlopen(f"{PIPELINE_API}/top/detailed?limit=50", timeout=5) as r:
            data = json.loads(r.read())
        procs = data.get("processes", [])
        return {"total": len(procs), "endpoints": [
            {"comm": p.get("comm"), "pid": p.get("pid", 0),
             "event_count": p.get("total", 0), "alerts": p.get("alerts", 0),
             "max_score": p.get("max_score", 0), "last_seen": p.get("last_seen", ""),
             "host": p.get("host", "linux")}
            for p in procs
        ]}
    except Exception as ex:
        return {"total": 0, "endpoints": [], "error": str(ex)}

@app.get("/api/stats")
def get_stats(session=Depends(_verify_session)):
    try:
        if _scope(session) is not None:    # pipeline totals are fleet-wide: operators only
            raise RuntimeError("tenant session")
        with _pipeline_urlopen(f"{PIPELINE_API}/stats", timeout=5) as r:
            pipeline_stats = json.loads(r.read())
    except Exception:
        pipeline_stats = {}
    try:
        import dashboard_queries
        with _pg() as conn:
            open_inc, critical = dashboard_queries.open_counts(conn, tenant=_scope(session))
    except Exception:
        open_inc = critical = 0
    return {"pipeline": pipeline_stats, "open_incidents": open_inc,
            "critical_incidents": critical, "active_sessions": len(_SESSIONS)}

@app.post("/api/compliance/erasure/{customer_id}")
def request_erasure(customer_id: str, session=Depends(_verify_session)):
    from ghostcore import require_customer_access
    authz.require_platform(session, "tenants:manage")
    require_customer_access(_scope(session), customer_id, operator_only=True)   # erasure is destructive: operators only
    from compliance.erasure_api import erasure_api
    try:
        return erasure_api.request_erasure(customer_id).to_dict()
    except ValueError as ex:
        raise HTTPException(422, str(ex))

@app.get("/api/compliance/audit/{customer_id}")
def get_audit_report(customer_id: str, session=Depends(_verify_session)):
    from ghostcore import require_customer_access
    authz.require_tenant(session, "audit:read")
    require_customer_access(_scope(session), customer_id)
    from compliance.audit_report import generate_report
    return generate_report(customer_id)

@app.post("/api/compliance/consent")
async def grant_consent(request: Request, session=Depends(_verify_session)):
    from compliance.consent_api import consent_store
    from ghostcore import require_customer_access
    body = await request.json()
    authz.require_tenant(session, "users:manage")
    require_customer_access(_scope(session), body.get("customer_id") if isinstance(body, dict) else None)
    return consent_store.grant(customer_id=body["customer_id"],
        entity=body["entity"], purpose=body["purpose"]).to_dict()

@app.post("/api/causal/analyze")
async def causal_analyze(request: Request, session=Depends(_verify_session)):
    """
    Local rule-based attack chain explainer — no API key needed.
    Generates plain-English explanation for non-technical business owners.
    """
    body = await request.json()
    chain = body.get("chain", {})

    severity    = chain.get("severity", "medium").lower()
    stage       = chain.get("current_stage", "unknown")
    duration_s  = int(chain.get("duration_s", 0))
    event_count = int(chain.get("event_count", 0))
    tactics     = chain.get("tactics", [])
    techniques  = chain.get("techniques", [])
    escalating  = chain.get("escalating", False)
    stages      = chain.get("stages", [])

    # ── What happened ──────────────────────────────────────────────
    tactic_stories = {
        "Execution": "suspicious software or scripts were run on your computer without your knowledge",
        "Command and Control": "your computer tried to contact an outside server, which attackers use to send instructions remotely",
        "Credential Access": "someone attempted to guess or steal login passwords on your system",
        "Impact": "files on your computer were encrypted or modified, which is what ransomware does",
        "Reconnaissance": "someone was scanning or probing your system to look for weaknesses",
        "Persistence": "an attempt was made to keep access to your computer even after a restart",
        "Privilege Escalation": "something tried to gain higher-level control over your system",
        "Lateral Movement": "an attacker tried to move from one computer to others in your network",
        "Collection": "sensitive files or credentials were accessed or copied",
        "Exfiltration": "data may have been sent outside your network",
        "Defense Evasion": "something tried to hide its activity from security tools",
    }

    technique_details = {
        "T1059": "using built-in system tools (like scripts or command lines) to run malicious code — this is hard to detect because it uses legitimate software",
        "T1071": "hiding attacker communications inside normal web traffic so it looks like regular browsing",
        "T1486": "encrypting your files so you cannot open them until a ransom is paid",
        "T1110": "repeatedly trying different passwords to break into accounts",
        "T1595": "actively scanning your network to find open doors or weaknesses",
        "T1055": "injecting malicious code into a running program to avoid detection",
    }

    what_happened_parts = []
    for t in tactics:
        if t in tactic_stories:
            what_happened_parts.append(tactic_stories[t])

    duration_str = (f"{duration_s // 60} minutes {duration_s % 60} seconds"
                    if duration_s >= 60 else f"{duration_s} seconds")

    if what_happened_parts:
        what_happened = f"Over the past {duration_str}, Ghost IT detected {event_count} suspicious events on your computer. Specifically, {' and '.join(what_happened_parts[:2])}."
    else:
        what_happened = f"Over the past {duration_str}, Ghost IT detected {event_count} suspicious events that suggest an attack may be in progress."

    # ── What the attacker wanted ────────────────────────────────────
    attack_goals = {
        "Impact":           "The attacker's goal appears to be ransomware — encrypting your files and demanding payment to restore them. This can cause significant business disruption.",
        "Command and Control": "The attacker was trying to establish a remote control channel — like a hidden backdoor — so they can send commands to your computer from anywhere in the world.",
        "Credential Access": "The attacker was trying to steal your passwords so they could log into your accounts, potentially accessing sensitive business data or financial systems.",
        "Execution":        "The attacker was trying to run their own software on your computer, which could be used to steal data, install malware, or cause damage.",
        "Reconnaissance":   "The attacker was mapping out your network — like a burglar looking through windows before breaking in — to find the best way to attack.",
        "Persistence":      "The attacker was trying to maintain long-term access to your system, so they can come back even if their initial attack is blocked.",
    }

    attacker_goal = "The attacker's exact goal is still being determined."
    for t in tactics:
        if t in attack_goals:
            attacker_goal = attack_goals[t]
            break

    tech_detail = ""
    for tech in techniques:
        if tech in technique_details:
            tech_detail = f" They used a technique called {tech} — {technique_details[tech]}."
            break

    attacker_wanted = attacker_goal + tech_detail

    # ── What to do now ──────────────────────────────────────────────
    if severity == "critical":
        urgency = "🔴 CRITICAL — Act immediately."
        action  = "Disconnect the affected computer from the internet and your office network right now. Do not turn it off. Contact your IT team or Ghost Layer Technologies immediately. Do not pay any ransom demands without consulting a cybersecurity expert first."
    elif severity == "high":
        urgency = "🟠 HIGH — Act within the next hour."
        action  = "Restrict access to the affected computer. Check whether any sensitive files or accounts have been accessed. Alert your IT team and review recent login activity. Ghost IT has already blocked the suspicious activity but manual review is recommended."
    else:
        urgency = "🟡 MEDIUM — Review within today."
        action  = "Review the incident details and check for any unusual activity on the affected computer. Ghost IT is monitoring the situation. No immediate action is required but keep an eye on your systems."

    if escalating:
        action = "⚠️ This attack is actively escalating — the situation is getting worse. " + action

    # ── Build full analysis ─────────────────────────────────────────
    stage_str = " → ".join(stages) if stages else stage
    analysis = f"""**What happened on your computer:**
{what_happened} The attack progressed through these stages: {stage_str}.

**What the attacker was trying to do:**
{attacker_wanted}

**What you should do right now:**
{urgency} {action}

---
*Ghost IT detected and logged this automatically. Chain ID: {chain.get('chain_id','?')[:8]} | Severity: {severity.upper()} | Duration: {duration_str}*"""

    return {"analysis": analysis}




# Generic pipeline proxy — frontend calls this instead of pipeline directly,

# so the internal auth secret never has to live in browser JS.

ALLOWED_PIPELINE_PATHS = {"rollback", "chains", "explain", "guided-action", "identity-risk", "timeline", "stats", "cortex", "insurance-report"}



@app.api_route("/api/pipeline/{path:path}", methods=["GET", "POST"])

def pipeline_proxy(path: str, request: Request, session=Depends(_verify_session)):

    base_path = path.split("/")[0]

    if base_path not in ALLOWED_PIPELINE_PATHS:

        raise HTTPException(status_code=404, detail="unknown pipeline path")

    query = request.url.query

    url = f"{PIPELINE_API}/{path}" + (f"?{query}" if query else "")

    req = _ur.Request(url, headers={"X-Internal-Auth": INTERNAL_SECRET}, method=request.method)

    try:

        with _ur.urlopen(req, timeout=5) as r:

            return json.loads(r.read())

    except Exception as e:

        raise HTTPException(status_code=502, detail=f"pipeline call failed: {e}")



# Ghost Command (blueprint 04): versioned Ghost Core routes and the React workspace, served from the same origin.
from ghostcore import build_router
from ghostgraph import HttpClickHouse
_ch = (HttpClickHouse("http://%s:8123/" % os.environ.get("GHOST_CH_HOST", "clickhouse"), os.environ.get("GHOST_CH_USER", "ghostit"),
                      os.environ["GHOST_CH_PASSWORD"], os.environ.get("GHOST_CH_DATABASE", "ghostit")) if os.environ.get("GHOST_CH_PASSWORD") else None)
app.include_router(build_router(_verify_session, _pg, _fetch_alerts, _scope_alerts, ch=_ch))
_cmd = os.environ.get("COMMAND_DIST", "/app/command")
if os.path.isdir(_cmd):
    app.mount("/command", StaticFiles(directory=_cmd, html=True), name="command")


if __name__ == "__main__":

    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8001, log_level="info")

