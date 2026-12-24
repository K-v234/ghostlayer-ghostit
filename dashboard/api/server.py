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
from fastapi.responses import StreamingResponse, JSONResponse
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

_DOCS = os.environ.get("GHOST_API_DOCS") == "1"
app = FastAPI(title="Ghost IT Dashboard API", version="1.0.0",
              docs_url="/docs" if _DOCS else None, redoc_url="/redoc" if _DOCS else None,
              openapi_url="/openapi.json" if _DOCS else None)
try:
    from tracing import init_tracing
except ImportError:
    try:
        from pipeline.tracing import init_tracing
    except ImportError:
        init_tracing = lambda *a, **k: False
init_tracing(app, "ghostit-dashboard-api")

import hardening
_CORS, _CORS_WARN = hardening.cors_origins(os.environ.get("GHOST_CORS_ORIGINS", ""))
if _CORS_WARN:
    import logging as _lg
    _lg.getLogger(__name__).warning(_CORS_WARN)
if _CORS:       # unset = same origin only (the dashboard is served by this host); set a comma list for a separately hosted dashboard or the dev server
    app.add_middleware(CORSMiddleware, allow_origins=_CORS, allow_methods=["*"], allow_headers=["*"], expose_headers=["Last-Event-ID"])


@app.get("/api/health")

def health_check():

    return {"status": "ok"}


@app.get("/api/ready")
def readiness():
    """Ready only when the data service this dashboard reads from answers. /api/health only says the process is up."""
    import urllib.request as _ur
    try:
        with _ur.urlopen(PIPELINE_API.rstrip("/") + "/health", timeout=2) as r:
            ok = 200 <= r.status < 300
    except Exception as ex:
        return JSONResponse({"status": "not_ready", "data_service": "unreachable"}, status_code=503)
    if not ok:
        return JSONResponse({"status": "not_ready", "data_service": "unhealthy"}, status_code=503)
    return {"status": "ready", "data_service": "ok"}


ALERT_TOKEN = os.environ.get("GHOST_ALERT_WEBHOOK_TOKEN", "")
ALERT_LOG = os.environ.get("GHOST_ALERT_LOG", "/data/grafana_alerts.jsonl")


@app.post("/api/alerts/grafana")
async def grafana_alert_webhook(request: Request):
    """Receives Grafana webhook notifications. Authenticated by a shared bearer token (not a user session)."""
    import hmac
    if not ALERT_TOKEN:
        raise HTTPException(503, "alert webhook not configured")
    sent = request.headers.get("authorization", "")
    if not hmac.compare_digest(sent.encode(), ("Bearer " + ALERT_TOKEN).encode()):
        raise HTTPException(401, "bad token")
    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > safe_input.MAX_WEBHOOK_BYTES:
        raise HTTPException(413, "payload too large")
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > safe_input.MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, "bad json")
    alerts = safe_input.dict_list(body.get("alerts") if isinstance(body, dict) else None, safe_input.MAX_ALERTS)
    for a in alerts:
        lab = a.get("labels") if isinstance(a.get("labels"), dict) else {}
        rec = {"received": datetime.now(timezone.utc).isoformat(), "status": a.get("status"), "alert": lab.get("alertname"),
               "severity": lab.get("severity"), "summary": (a.get("annotations") if isinstance(a.get("annotations"), dict) else {}).get("summary"), "starts_at": a.get("startsAt"),
               "labels": {str(k)[:40]: str(v)[:120] for k, v in list(lab.items())[:12]}}
        log.warning("grafana alert %s", json.dumps(rec))
        try:
            alert_log.append(ALERT_LOG, json.dumps(rec))
        except OSError as e:
            # UI-01: a lost alert must be visible. 503 makes Grafana retry and show the contact point as failing; the same alert may
            # arrive twice after a retry, which is harmless (the log is a record, not a queue).
            log.error("alert log write failed: %s", e)
            raise HTTPException(503, "alert could not be recorded; retry")
    return {"received": len(alerts)}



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
        write_json_atomic(SESSION_FILE, serialisable)   # temp file, fsync, rename: a crash cannot leave a half-written session file
    except Exception as e:
        log.error("session file save failed: %s", e)

_SESSIONS: dict[str, dict] = {k: v for k, v in _load_sessions().items() if v.get("user_id")}   # sessions of the old tenancy.json login are dropped
SESSION_TTL = timedelta(hours=8)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authz
import safe_input
import dash_cache
import alert_log
from atomic_file import write_json_atomic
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


_LOGIN_LIMIT = hardening.LoginLimiter(max_fail=int(os.environ.get("GHOST_LOGIN_MAX_FAIL", "10")), window=float(os.environ.get("GHOST_LOGIN_WINDOW_SEC", "300")))


@app.post("/api/auth/login")
async def login(request: Request):
    body = await request.json()
    username = body.get("username", "")
    password = body.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(400, "username and password are required")
    # Users, roles and lockout live in PostgreSQL (db/identity.py). There is no static admin and no all-tenants account.
    import identity
    client = request.client.host if request.client else ""
    wait = _LOGIN_LIMIT.retry_after(client)
    if wait:
        raise HTTPException(429, "Too many failed sign-in attempts. Try again later.", headers={"Retry-After": str(wait)})
    try:
        with _pg() as conn:
            user = identity.authenticate(conn, username, password, client)
    except Exception as ex:
        log.error(f"login backend error: {ex}")
        raise HTTPException(503, "Login is temporarily unavailable")
    if not user:
        _LOGIN_LIMIT.failure(client)
        raise HTTPException(401, "Invalid credentials")
    _LOGIN_LIMIT.success(client)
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

# ---- ClickHouse-backed dashboard sources (the old pipeline's in-memory store is being retired) -------------------------
import threading as _th
import urllib.parse as _up
DASH_SOURCE = os.environ.get("GHOST_DASH_SOURCE", "clickhouse")      # "pipeline" restores the old behaviour
_DASH_CACHE = {}
_DASH_LOCK = _th.Lock()


class _JsonBody:
    """Looks like a urlopen response for code that does `with source as r: json.loads(r.read())`."""
    def __init__(self, obj): self._b = json.dumps(obj).encode()
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self): return self._b


def _dash_cached(key, ttl, fn):
    return dash_cache.cached(_DASH_CACHE, _DASH_LOCK, key, ttl, fn)


def _ch_rows(sql, timeout=5):
    params = _up.urlencode({"database": os.environ.get("GHOST_CH_DATABASE", "ghostit"), "default_format": "JSONEachRow",
                            "max_execution_time": 4, "max_memory_usage": 600_000_000,
                            "output_format_json_quote_64bit_integers": 0})
    url = "http://%s:%s/?%s" % (os.environ.get("GHOST_CH_HOST", "clickhouse"), os.environ.get("GHOST_CH_PORT", "8123"), params)
    req = _ur.Request(url, data=sql.encode(), method="POST", headers={
        "X-ClickHouse-User": os.environ.get("GHOST_CH_USER", "ghostit"), "X-ClickHouse-Key": os.environ.get("GHOST_CH_PASSWORD", "")})
    with _ur.urlopen(req, timeout=timeout) as r:
        return [json.loads(line) for line in r.read().decode().splitlines() if line.strip()]


def _ch_alert_row(r):
    reasons = r.get("reasons")
    if isinstance(reasons, str):
        try:
            reasons = json.loads(reasons) if reasons[:1] in ("[", "{") else ([reasons] if reasons else [])
        except Exception:
            reasons = [reasons]
    return {"id": r.get("id"), "ts": r.get("ts"), "received_at": r.get("received_at"), "pid": r.get("pid"),
            "ppid": r.get("ppid"), "uid": r.get("uid"), "comm": r.get("comm"), "type": r.get("type"),
            "score": r.get("score"), "alert": bool(r.get("alert")), "reasons": reasons or [],
            "file": r.get("file"), "args": r.get("args"), "daddr": r.get("daddr") or None, "dport": r.get("dport") or None,
            "dpdp_pii_flag": bool(r.get("dpdp_pii_flag")), "host": r.get("host") or "linux",
            "agent": r.get("agent") or "linux-c1", "integrity": r.get("integrity"), "source_ip": None, "_tier": None,
            "machine_id": r.get("machine_id") or None, "customer_id": r.get("customer_id") or None}


def _ch_alerts(limit, tenant=None, cursor=None):
    cols = ("id, ts, received_at, pid, ppid, uid, comm, type, score, alert, reasons, file, args, daddr, dport, "
            "dpdp_pii_flag, host, agent, integrity, machine_id, customer_id")
    cond = ""
    if tenant is not None:        # the tenant filter runs inside ClickHouse, so a quiet tenant is not crowded out by a noisy one
        cond = safe_input.tenant_alert_filter(tenant, _tenant_endpoints(tenant))
        if cond is None:
            return []
    cond += hardening.cursor_condition(cursor)      # keyset page: rows strictly older than the cursor (raises ValueError on a bad one)
    rows = []
    for window in (900, 86400):          # cheap recent window first; widen only when too few alerts are found
        rows = _ch_rows("SELECT %s FROM ghost_events WHERE received_dt >= now() - INTERVAL %d SECOND AND alert = 1%s "
                        "ORDER BY received_dt DESC, id DESC LIMIT %d" % (cols, window, cond, int(limit)))
        if len(rows) >= limit:
            break
    return [_ch_alert_row(r) for r in rows]


def _alert_noise_filter(alerts):
    cutoff = int(time.time()) - 86400
    return [
        a for a in alerts
        if a.get("comm", "") not in NOISE_COMMS
        and a.get("received_at", 0) > cutoff
        and not any(n in str(a.get("reasons", "")) for n in NOISE_REASONS)
        and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 1.")
        and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 127.")
        and not str(a.get("file", "")).startswith("python3 made outbound TCP connection to 11.")
    ]


def _fetch_alerts(limit: int = 50, tenant=None, cursor=None) -> list[dict]:
    if DASH_SOURCE != "clickhouse":
        return _fetch_alerts_pipeline(limit)
    try:
        rows = _dash_cached(("alerts", limit, tenant, cursor), 2.0, lambda: _ch_alerts(limit, tenant, cursor))
        return _alert_noise_filter(rows)
    except Exception as ex:
        log.warning("ClickHouse alerts failed (%s); returning 503", ex)
        raise HTTPException(503, "ClickHouse unavailable")


def _top_source(limit):
    if DASH_SOURCE != "clickhouse":
        return _pipeline_urlopen(f"{PIPELINE_API}/top/detailed?limit={limit}", timeout=5)
    try:
        def q():
            rows = _ch_rows("SELECT comm, pid, count() AS total, countIf(alert) AS alerts, max(score) AS max_score, "
                            "max(received_at) AS last_seen, any(host) AS host, uniqExact(type) AS event_types "
                            "FROM ghost_events WHERE received_dt >= now() - INTERVAL 300 SECOND "
                            "GROUP BY comm, pid ORDER BY total DESC LIMIT %d" % int(limit))
            return {"processes": [{"comm": r.get("comm"), "pid": r.get("pid", 0), "total": r.get("total", 0),
                                   "alerts": r.get("alerts", 0), "max_score": r.get("max_score", 0),
                                   "last_seen": r.get("last_seen", 0), "event_types": r.get("event_types", 0),
                                   "host": r.get("host") or "linux"} for r in rows]}
        return _JsonBody(_dash_cached(("top", limit), 5.0, q))
    except Exception as ex:
        log.warning("ClickHouse process list failed (%s); returning 503", ex)
        raise HTTPException(503, "ClickHouse unavailable")


def _stats_source():
    if DASH_SOURCE != "clickhouse":
        return _pipeline_urlopen(f"{PIPELINE_API}/stats", timeout=5)
    try:
        def q():
            w = _ch_rows("SELECT count() AS n, countIf(alert) AS a, uniqExact(pid) AS up, uniqExact(comm) AS uc "
                         "FROM ghost_events WHERE received_dt >= now() - INTERVAL 300 SECOND")[0]
            try:
                total = int(_ch_rows("SELECT sum(rows) AS t FROM system.parts WHERE database = 'ghostit' "
                                     "AND table = 'ghost_events' AND active")[0]["t"])
            except Exception:
                total = int(w["n"])
            return {"total": total, "alerts": int(w["a"]), "unique_pids": int(w["up"]), "unique_procs": int(w["uc"]),
                    "hot_buffer": int(w["n"]), "first_seen": None,
                    "last_seen": datetime.now(timezone.utc).astimezone().isoformat(), "source": "clickhouse"}
        return _JsonBody(_dash_cached(("stats",), 5.0, q))
    except Exception as ex:
        log.warning("ClickHouse stats failed (%s); returning 503", ex)
        raise HTTPException(503, "ClickHouse unavailable")


def _fetch_alerts_pipeline(limit: int = 50) -> list[dict]:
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
        try:
            alerts = _scope_alerts(_fetch_alerts(50, tenant), tenant)
        except Exception as ex:
            log.warning("alert stream: source unavailable (%s); no new alerts this poll", ex)
            alerts = []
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
    for cid, cdata in customers.items():
        scoped_alerts = _scope_alerts(_fetch_alerts(500, cid), cid)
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
        # No executor is wired up yet: the request is recorded only, nothing is applied to the tenant.
        results.append({"customer_id": cid, "status": "not_executed", "action": action, "reason": "bulk actions are not implemented; nothing was applied"})
    log.info(f"[MSP bulk] {action} requested for {len(results)} clients by {session.get('username')}; not executed")
    return {"action": action, "total_clients": len(results), "results": results}
@app.get("/api/alerts")
def get_alerts(limit: int = 100, before: str = "", session=Depends(_verify_session)):
    # V1.5 multi-tenant: scope results to the logged-in user's customer.
    # customer_id "_all_" (Ghost Layer internal/super-admin) bypasses
    # filtering entirely.
    tenant = authz.require_tenant(session, "alerts:read")
    limit = max(1, min(int(limit), 500))
    try:
        hardening.cursor_condition(before or None)
    except ValueError:
        raise HTTPException(400, "bad cursor")
    alerts = _scope_alerts(_fetch_alerts(limit, tenant, before or None), tenant)
    out = {"total": len(alerts), "alerts": alerts}
    if len(alerts) >= limit and alerts and alerts[-1].get("received_at") is not None and alerts[-1].get("id") is not None:
        out["next_before"] = hardening.encode_cursor(alerts[-1]["received_at"], alerts[-1]["id"])    # UI-04: pass back as ?before= for the next page
    return out

@app.get("/api/playbook/{rule_id}")
def get_playbook_endpoint(rule_id: str, session=Depends(_verify_session)):
    authz.require_identity(session)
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
        # A failed query must NOT look like "no incidents": answer 503 so the screen shows an error, not an empty list.
        return JSONResponse({"error": "incidents unavailable"}, status_code=503)

@app.get("/api/incidents/{incident_id}/explain")
def explain_incident(incident_id: str, session=Depends(_verify_session)):
    """The story of one incident from the recorded facts (gcrf/explain.py). Tenant-scoped: another tenant's incident is a 404."""
    _tenant = authz.require_tenant(session, "incidents:read")
    from gcrf import explain as _explain
    try:
        with _pg() as conn:
            return _explain.explain(conn, _tenant, incident_id)
    except _explain.ExplainError:
        raise HTTPException(404, "no such incident")

import isolation_review   # tenant-scoped read side for isolation proposals; the decisions go through gcrf.isolation_desk
from pydantic import BaseModel as _BaseModel, Field as _Field


class _IsolationNote(_BaseModel):
    note: str = _Field("", max_length=500)


class _IsolationVerdict(_BaseModel):
    verdict: str = _Field(..., max_length=20)
    note: str = _Field("", max_length=500)


@app.post("/api/incidents/{incident_id}/verdict")
def incident_verdict(incident_id: str, body: _IsolationVerdict, session=Depends(_verify_session)):
    """A named person's judgement on one incident of their own tenant (true_positive / false_positive / unknown). Another tenant's incident is a 404."""
    tenant = authz.require_tenant(session, "incidents:update")
    who = session.get("username")
    from gcrf import incident_verdicts as _iv
    with _pg() as conn:
        try:
            _iv.set_verdict(conn, tenant, incident_id, who, body.verdict, body.note)
        except _iv.VerdictError as ex:
            if str(ex) == "no such incident":
                raise HTTPException(404, "no such incident")
            raise HTTPException(409, str(ex))
        # CMP-04: a true-positive verdict on a high or critical incident may record a pending breach (off unless GHOST_BREACH_REGISTER=1).
        # A failure here must never undo or block the verdict.
        try:
            from compliance import breach_trigger as _bt
            import compliance_store as _cstore
            _bt.maybe_register(conn, tenant, incident_id, body.verdict, who, _cstore)
        except Exception as ex:
            logging.getLogger("ghostit.breach").error("breach registration step failed for incident %s: %s", incident_id, ex)
    return {"incident_id": incident_id, "verdict": body.verdict, "by": who}


@app.get("/api/isolation/proposals")
def isolation_proposals(status: str = None, limit: int = 50, session=Depends(_verify_session)):
    _tenant = authz.require_tenant(session, "incidents:read")
    with _pg() as conn:
        return isolation_review.list_cases(conn, _tenant, status, limit)


def _isolation_decide(session, proposal_id, note, approve):
    tenant = authz.require_tenant(session, "approvals:decide")
    who = session.get("username")
    with _pg() as conn:
        mine = isolation_review.proposal_in_tenant(conn, tenant, proposal_id)
    if not mine:
        raise HTTPException(404, "no such proposal")
    from gcrf import isolation_desk as _desk
    try:
        (_desk.approve if approve else _desk.deny)(proposal_id, who, note)
    except _desk.DeskError as ex:
        raise HTTPException(409, str(ex))
    return {"proposal_id": proposal_id, "status": "approved" if approve else "denied", "by": who}


@app.post("/api/isolation/proposals/{proposal_id}/approve")
def isolation_approve(proposal_id: str, body: _IsolationNote, session=Depends(_verify_session)):
    return _isolation_decide(session, proposal_id, body.note, True)


@app.post("/api/isolation/proposals/{proposal_id}/deny")
def isolation_deny(proposal_id: str, body: _IsolationNote, session=Depends(_verify_session)):
    return _isolation_decide(session, proposal_id, body.note, False)


@app.post("/api/isolation/outcomes/{outcome_id}/verdict")
def isolation_verdict(outcome_id: str, body: _IsolationVerdict, session=Depends(_verify_session)):
    tenant = authz.require_tenant(session, "incidents:update")
    who = session.get("username")
    from gcrf import outcomes as _outcomes
    with _pg() as conn:
        if not isolation_review.outcome_in_tenant(conn, tenant, outcome_id):
            raise HTTPException(404, "no such case")
        try:
            _outcomes.set_verdict(conn, outcome_id, who, body.verdict, body.note)
        except _outcomes.OutcomeError as ex:
            raise HTTPException(409, str(ex))
    return {"outcome_id": outcome_id, "verdict": body.verdict, "by": who}


@app.get("/api/endpoints")
def get_endpoints(session=Depends(_verify_session)):
    authz.require_identity(session)
    if _scope(session) is not None:       # the process list is host-wide and carries no tenant: operators only
        return {"total": 0, "endpoints": [], "note": "process list is operator-only; see /api/v2/endpoints"}
    try:
        with _top_source(50) as r:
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
        log.error(f"endpoints error: {ex}")
        return {"total": 0, "endpoints": [], "error": "endpoints unavailable"}

@app.get("/api/stats")
def get_stats(session=Depends(_verify_session)):
    authz.require_identity(session)
    try:
        if _scope(session) is not None:    # pipeline totals are fleet-wide: operators only
            raise RuntimeError("tenant session")
        with _stats_source() as r:
            pipeline_stats = json.loads(r.read())
    except Exception:
        pipeline_stats = {}
    _now = datetime.now(timezone.utc)
    for _k in [k for k, v in _SESSIONS.items() if _now > v["expires"]]:      # expired sessions are not active
        _SESSIONS.pop(_k, None)
    try:
        import dashboard_queries
        with _pg() as conn:
            open_inc, critical = dashboard_queries.open_counts(conn, tenant=_scope(session))
    except Exception:
        open_inc = critical = 0
    return {"pipeline": pipeline_stats, "pipeline_restricted": _scope(session) is not None, "open_incidents": open_inc,
            "critical_incidents": critical, "active_sessions": (len(_SESSIONS) if _scope(session) is None else None)}

def _erasure_mod():
    import sys as _s
    if "/app/db" not in _s.path:
        _s.path.insert(0, "/app/db")
    import erasure_approval
    return erasure_approval


def _uuid_or_422(v):
    import uuid as _u
    try:
        return str(_u.UUID(v))
    except ValueError:
        raise HTTPException(422, "invalid id")


def _run_erasure_bg(rec):
    try:
        from compliance.erasure_api import erasure_api
        erasure_api.run_erasure(rec)
    except Exception as ex:
        log.error(f"background erasure {rec.erasure_id} failed: {ex}")


@app.post("/api/compliance/erasure/{customer_id}", status_code=202)
def request_erasure(customer_id: str, session=Depends(_verify_session)):
    """Permanent erasure needs TWO different platform operators: this call only opens the request and returns at once."""
    from ghostcore import require_customer_access
    authz.require_platform(session, "tenants:manage")
    require_customer_access(_scope(session), customer_id, operator_only=True)   # erasure is destructive: operators only
    ea = _erasure_mod()
    try:
        with _pg() as conn:
            aid, new = ea.request(conn, customer_id, session.get("user_id"))
    except ValueError as ex:
        raise HTTPException(422, str(ex))
    return {"approval_id": aid, "customer_id": customer_id, "status": "awaiting_second_approver", "new": new,
            "needs": "a different platform operator with the approvals:decide permission"}


@app.get("/api/compliance/erasure/pending")
def pending_erasures(session=Depends(_verify_session)):
    if not (authz.has(session, "approvals:decide") or authz.has(session, "tenants:manage")) or _scope(session) is not None:
        raise HTTPException(403, "platform operators only")
    ea = _erasure_mod()
    with _pg() as conn:
        rows = ea.pending(conn)
    return {"total": len(rows), "pending": [{"approval_id": str(r["approval_id"]), "customer_id": r["customer_id"],
            "requested_by": r["requested_by_name"], "requested_at": str(r["requested_at"]), "expires_at": str(r["expires_at"])} for r in rows]}


@app.post("/api/compliance/erasure/approvals/{approval_id}/approve", status_code=202)
def approve_erasure(approval_id: str, session=Depends(_verify_session)):
    authz.require_platform(session, "approvals:decide")
    aid = _uuid_or_422(approval_id)
    ea = _erasure_mod()
    from compliance.erasure_api import erasure_api
    try:
        with _pg() as conn:
            cid = ea.approve(conn, aid, session.get("user_id"))
            rec = erasure_api.create_erasure(cid)
    except ValueError as ex:
        raise HTTPException(409, str(ex))
    import threading
    threading.Thread(target=_run_erasure_bg, args=(rec,), daemon=True, name="erasure-" + rec.erasure_id[:8]).start()
    return {"erasure_id": rec.erasure_id, "customer_id": cid, "status": "running",
            "poll": "/api/compliance/erasure/status/" + rec.erasure_id}


@app.post("/api/compliance/erasure/approvals/{approval_id}/reject")
def reject_erasure(approval_id: str, session=Depends(_verify_session)):
    authz.require_platform(session, "approvals:decide")
    aid = _uuid_or_422(approval_id)
    ea = _erasure_mod()
    try:
        with _pg() as conn:
            return {"approval_id": aid, "status": ea.reject(conn, aid, session.get("user_id"))}
    except ValueError as ex:
        raise HTTPException(409, str(ex))


@app.post("/api/compliance/erasure/approvals/{approval_id}/cancel")
def cancel_erasure(approval_id: str, session=Depends(_verify_session)):
    authz.require_platform(session, "tenants:manage")
    aid = _uuid_or_422(approval_id)
    ea = _erasure_mod()
    try:
        with _pg() as conn:
            return {"approval_id": aid, "status": ea.cancel(conn, aid, session.get("user_id"))}
    except ValueError as ex:
        raise HTTPException(409, str(ex))


@app.get("/api/compliance/erasure/status/{erasure_id}")
def erasure_status(erasure_id: str, session=Depends(_verify_session)):
    authz.require_platform(session, "tenants:manage")
    _uuid_or_422(erasure_id)
    from compliance.erasure_api import erasure_api
    rec = erasure_api.get_status(erasure_id)
    if rec is None:
        raise HTTPException(404, "unknown erasure")
    return rec.to_dict()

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
    missing = [k for k in ("customer_id", "entity", "purpose") if not isinstance(body.get(k), str) or not body.get(k)]
    if missing:
        raise HTTPException(400, "missing or invalid field(s): " + ", ".join(missing))
    return consent_store.grant(customer_id=body["customer_id"],
        entity=body["entity"], purpose=body["purpose"]).to_dict()

@app.post("/api/causal/analyze")
async def causal_analyze(request: Request, session=Depends(_verify_session)):
    authz.require_identity(session)
    """
    Local rule-based attack chain explainer — no API key needed.
    Generates plain-English explanation for non-technical business owners.
    """
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, "bad json")
    chain = body.get("chain", {}) if isinstance(body, dict) else {}
    if not isinstance(chain, dict):
        raise HTTPException(400, "chain must be an object")

    severity    = str(chain.get("severity") or "medium").lower()
    stage       = chain.get("current_stage", "unknown")
    duration_s  = safe_input.to_int(chain.get("duration_s"))
    event_count = safe_input.to_int(chain.get("event_count"))
    tactics     = safe_input.str_list(chain.get("tactics"))
    techniques  = safe_input.str_list(chain.get("techniques"))
    escalating  = chain.get("escalating", False)
    stages      = chain.get("stages") if isinstance(chain.get("stages"), list) else []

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

import pipeline_access   # operators only, GET only, fixed path allow-list (no rollback): see pipeline_access.py



@app.api_route("/api/pipeline/{path:path}", methods=["GET", "POST"])

def pipeline_proxy(path: str, request: Request, session=Depends(_verify_session)):

    pipeline_access.authorize(session, path, request.method)

    query = request.url.query

    url = f"{PIPELINE_API}/{path}" + (f"?{query}" if query else "")

    req = _ur.Request(url, headers={"X-Internal-Auth": INTERNAL_SECRET}, method=request.method)

    try:

        with _ur.urlopen(req, timeout=5) as r:

            return json.loads(r.read())

    except Exception as e:

        log.error("pipeline call failed: %s", e)
        raise HTTPException(status_code=502, detail="pipeline call failed")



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

