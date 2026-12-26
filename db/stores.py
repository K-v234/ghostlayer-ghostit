"""Ghost IT PostgreSQL data access: incidents/alerts, endpoints, policies, commands.

Every function takes a connection from ghostit_db.connect() / ghostit_db.pool() (dict rows)
and leaves committing to the caller's `with` block.
"""
import json
import uuid


def _jtext(v, default):
    """JSON column value as text; anything invalid becomes the default instead of failing a write."""
    if v is None:
        return default
    if isinstance(v, (list, dict)):
        return json.dumps(v)
    try:
        json.loads(v)
        return v
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ incidents / alerts
_INC_SQL = """
INSERT INTO incidents (incident_id, tenant_id, created_at, updated_at, host, severity, confidence,
    window_type, tactic_id, tactic_name, technique_id, technique_name, alert_count,
    alert_ids, sources, summary, closed)
VALUES (%(incident_id)s, %(tenant_id)s, %(created_at)s::timestamptz, %(updated_at)s::timestamptz,
    %(host)s, %(severity)s, %(confidence)s, %(window_type)s, %(tactic_id)s, %(tactic_name)s,
    %(technique_id)s, %(technique_name)s, %(alert_count)s, %(alert_ids)s::jsonb,
    %(sources)s::jsonb, %(summary)s, %(closed)s)
ON CONFLICT (incident_id) DO UPDATE SET
    updated_at = EXCLUDED.updated_at, severity = EXCLUDED.severity,
    confidence = EXCLUDED.confidence, alert_count = EXCLUDED.alert_count,
    alert_ids = EXCLUDED.alert_ids, sources = EXCLUDED.sources,
    summary = EXCLUDED.summary, closed = EXCLUDED.closed
{guard}
RETURNING (xmax = 0) AS inserted
"""


def upsert_incident(conn, row: dict, only_if_newer: bool = False) -> str:
    """Insert or update an incident. Returns 'inserted', 'updated' or 'skipped'.
    only_if_newer=True (used when merging old stores) never overwrites a newer row."""
    p = dict(row)
    p.setdefault("tenant_id", "default")
    p["alert_ids"] = _jtext(p.get("alert_ids"), "[]")
    p["sources"] = _jtext(p.get("sources"), "[]")
    for k, d in (("host", ""), ("summary", ""), ("alert_count", 0), ("closed", False)):
        p.setdefault(k, d)
    guard = "WHERE incidents.updated_at < EXCLUDED.updated_at" if only_if_newer else ""
    r = conn.execute(_INC_SQL.format(guard=guard), p).fetchone()
    if r is None:
        return "skipped"
    return "inserted" if r["inserted"] else "updated"


def upsert_alert(conn, row: dict) -> bool:
    """Insert an alert; True if it was new (alerts are immutable, duplicates are ignored)."""
    p = dict(row)
    p.setdefault("tenant_id", "default")
    p["raw_json"] = _jtext(p.get("raw_json"), "{}")
    for k, d in (("pid", 0), ("host", ""), ("comm", ""), ("reason", ""), ("event_type", ""),
                 ("incident_id", None)):
        p.setdefault(k, d)
    r = conn.execute(
        """INSERT INTO alerts (alert_id, incident_id, tenant_id, source, severity, ts, pid, host,
               comm, reason, event_type, raw_json)
           VALUES (%(alert_id)s, %(incident_id)s, %(tenant_id)s, %(source)s, %(severity)s,
               %(ts)s::timestamptz, %(pid)s, %(host)s, %(comm)s, %(reason)s, %(event_type)s,
               %(raw_json)s::jsonb)
           ON CONFLICT (alert_id) DO NOTHING RETURNING alert_id""", p).fetchone()
    return r is not None


def get_incident(conn, incident_id, tenant=None):
    """tenant=None is the engine-internal, all-tenant read. Anything that serves a customer must pass the caller's tenant."""
    return conn.execute("SELECT * FROM incidents WHERE incident_id = %s AND (%s::text IS NULL OR tenant_id = %s)",
                        (incident_id, tenant, tenant)).fetchone()


def open_incidents(conn, host="", severity=None, tactic_id="", limit=100):
    q, p = "SELECT * FROM incidents WHERE NOT closed", []
    if host:
        q += " AND host = %s"; p.append(host)
    if severity:
        q += " AND severity = %s"; p.append(severity)
    if tactic_id:
        q += " AND tactic_id = %s"; p.append(tactic_id)
    return conn.execute(q + " ORDER BY updated_at DESC LIMIT %s", p + [limit]).fetchall()


def incidents_in_range(conn, start, end, host=""):
    q, p = "SELECT * FROM incidents WHERE created_at BETWEEN %s AND %s", [start, end]
    if host:
        q += " AND host = %s"; p.append(host)
    return conn.execute(q + " ORDER BY created_at DESC", p).fetchall()


def recent_incidents(conn, limit=50):
    return conn.execute("SELECT * FROM incidents ORDER BY created_at DESC LIMIT %s", (limit,)).fetchall()


def incident_count(conn, closed=None) -> int:
    if closed is None:
        return conn.execute("SELECT count(*) AS n FROM incidents").fetchone()["n"]
    return conn.execute("SELECT count(*) AS n FROM incidents WHERE closed = %s", (closed,)).fetchone()["n"]


def close_incident(conn, incident_id, tenant=None) -> bool:
    return conn.execute("UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = %s "
                        "AND (%s::text IS NULL OR tenant_id = %s)", (incident_id, tenant, tenant)).rowcount > 0


def close_stale(conn, hours=4) -> int:
    """Close open incidents older than `hours` (used on correlator start)."""
    return conn.execute("UPDATE incidents SET closed = true, updated_at = now() "
                        "WHERE NOT closed AND created_at < now() - (%s * interval '1 hour')",
                        (hours,)).rowcount


def erase_host(conn, host, tenant=None) -> dict:
    """Delete a host's incidents and alerts (DPDP erasure). Pass the tenant: host names are not unique across tenants,
    and without it every tenant's host of that name is erased."""
    a = conn.execute("DELETE FROM alerts WHERE host = %s AND (%s::text IS NULL OR tenant_id = %s)", (host, tenant, tenant)).rowcount
    i = conn.execute("DELETE FROM incidents WHERE host = %s AND (%s::text IS NULL OR tenant_id = %s)", (host, tenant, tenant)).rowcount
    return {"incidents": i, "alerts": a}


# ------------------------------------------------------------------ endpoints
def upsert_endpoint(conn, tenant_id, endpoint_id, hostname="", platform="", agent_version="",
                    cert_fingerprint=None, attributes=None) -> dict:
    """Register or refresh an endpoint. first_seen never changes; blank fields never erase old values."""
    return conn.execute(
        """INSERT INTO endpoints (tenant_id, endpoint_id, hostname, platform, agent_version,
               cert_fingerprint, attributes)
           VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
           ON CONFLICT (tenant_id, endpoint_id) DO UPDATE SET
               hostname = COALESCE(NULLIF(EXCLUDED.hostname, ''), endpoints.hostname),
               platform = COALESCE(NULLIF(EXCLUDED.platform, ''), endpoints.platform),
               agent_version = COALESCE(NULLIF(EXCLUDED.agent_version, ''), endpoints.agent_version),
               cert_fingerprint = COALESCE(EXCLUDED.cert_fingerprint, endpoints.cert_fingerprint),
               attributes = endpoints.attributes || EXCLUDED.attributes,
               last_seen = clock_timestamp()
           RETURNING *""",
        (tenant_id, endpoint_id, hostname, platform, agent_version, cert_fingerprint,
         _jtext(attributes, "{}"))).fetchone()


def touch_endpoint(conn, tenant_id, endpoint_id) -> bool:
    return conn.execute("UPDATE endpoints SET last_seen = clock_timestamp() WHERE tenant_id = %s AND endpoint_id = %s",
                        (tenant_id, endpoint_id)).rowcount > 0


def set_endpoint_status(conn, tenant_id, endpoint_id, status) -> bool:
    return conn.execute("UPDATE endpoints SET status = %s WHERE tenant_id = %s AND endpoint_id = %s",
                        (status, tenant_id, endpoint_id)).rowcount > 0


def list_endpoints(conn, tenant_id, status=None):
    q, p = "SELECT * FROM endpoints WHERE tenant_id = %s", [tenant_id]
    if status:
        q += " AND status = %s"; p.append(status)
    return conn.execute(q + " ORDER BY endpoint_id", p).fetchall()


# ------------------------------------------------------------------ policies
def publish_policy(conn, tenant_id, name, body, created_by="") -> int:
    """Create the next version of a policy and make it the active one. Returns the version."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tenant_id + "/" + name,))
    v = conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS v FROM policies WHERE tenant_id = %s AND name = %s",
                     (tenant_id, name)).fetchone()["v"]
    conn.execute("UPDATE policies SET active = false WHERE tenant_id = %s AND name = %s AND active",
                 (tenant_id, name))
    conn.execute("INSERT INTO policies (tenant_id, name, version, body, active, created_by) "
                 "VALUES (%s, %s, %s, %s::jsonb, true, %s)",
                 (tenant_id, name, v, _jtext(body, "{}"), created_by))
    return v


def activate_policy(conn, tenant_id, name, version):
    """Roll back (or forward) to an existing version."""
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (tenant_id + "/" + name,))
    if conn.execute("SELECT 1 FROM policies WHERE tenant_id = %s AND name = %s AND version = %s",
                    (tenant_id, name, version)).fetchone() is None:
        raise ValueError("no policy %s/%s version %s" % (tenant_id, name, version))
    conn.execute("UPDATE policies SET active = false WHERE tenant_id = %s AND name = %s AND active",
                 (tenant_id, name))
    conn.execute("UPDATE policies SET active = true WHERE tenant_id = %s AND name = %s AND version = %s",
                 (tenant_id, name, version))


def active_policy(conn, tenant_id, name):
    return conn.execute("SELECT * FROM policies WHERE tenant_id = %s AND name = %s AND active",
                        (tenant_id, name)).fetchone()


# ------------------------------------------------------------------ commands
def enqueue_command(conn, tenant_id, endpoint_id, kind, payload=None, requested_by="", ttl_seconds=900) -> str:
    """Queue a command for an enrolled endpoint. Returns the command id."""
    r = conn.execute(
        """INSERT INTO commands (tenant_id, endpoint_id, kind, payload, requested_by, expires_at)
           VALUES (%s, %s, %s, %s::jsonb, %s, now() + (%s * interval '1 second'))
           RETURNING command_id""",
        (tenant_id, endpoint_id, kind, _jtext(payload, "{}"), requested_by, ttl_seconds)).fetchone()
    return str(r["command_id"])


def claim_commands(conn, tenant_id, endpoint_id, limit=10):
    """Hand queued, unexpired commands to ONE caller (SKIP LOCKED: concurrent callers never share one)."""
    return conn.execute(
        """WITH c AS (
               UPDATE commands SET status = 'sent', sent_at = now()
               WHERE command_id IN (
                   SELECT command_id FROM commands
                   WHERE tenant_id = %s AND endpoint_id = %s AND status = 'queued' AND expires_at > now()
                   ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED)
               RETURNING *)
           SELECT * FROM c ORDER BY created_at""", (tenant_id, endpoint_id, limit)).fetchall()


def complete_command(conn, command_id, ok: bool, result=None, tenant_id=None, endpoint_id=None) -> bool:
    """Record the agent's outcome. Only a command that was sent can complete. A caller acting for an endpoint must pass
    tenant_id and endpoint_id: then only that endpoint's own command can be completed."""
    return conn.execute(
        "UPDATE commands SET status = %s, completed_at = now(), result = %s::jsonb "
        "WHERE command_id = %s AND status = 'sent' AND (%s::text IS NULL OR tenant_id = %s) "
        "AND (%s::text IS NULL OR endpoint_id = %s)",
        ("done" if ok else "failed", _jtext(result, "null"), uuid.UUID(str(command_id)),
         tenant_id, tenant_id, endpoint_id, endpoint_id)).rowcount > 0


def cancel_command(conn, command_id, tenant_id=None) -> bool:
    return conn.execute("UPDATE commands SET status = 'cancelled', completed_at = now() "
                        "WHERE command_id = %s AND status IN ('queued', 'sent') AND (%s::text IS NULL OR tenant_id = %s)",
                        (uuid.UUID(str(command_id)), tenant_id, tenant_id)).rowcount > 0


def expire_commands(conn) -> int:
    return conn.execute("UPDATE commands SET status = 'expired', completed_at = now() "
                        "WHERE status IN ('queued', 'sent') AND expires_at < now()").rowcount


def tenant_of_alert(raw_json, fallback="default"):
    """The customer an alert belongs to, taken from the alert itself (raw_json carries customer_id); the process-wide
    tenant is only a fallback for alerts that carry none."""
    import json as _j
    d = raw_json
    if isinstance(d, (str, bytes)):
        try:
            d = _j.loads(d)
        except ValueError:
            d = {}
    v = d.get("customer_id") if isinstance(d, dict) else None
    return v if isinstance(v, str) and v else fallback


def settle_incident_tenant(conn, incident_id) -> bool:
    """An incident still on the placeholder tenant takes the tenant of its first tenant-tagged alert. Works in either
    write order (incident first or alert first) and never moves an incident that already has a real tenant."""
    if not incident_id:
        return False
    return conn.execute(
        """UPDATE incidents SET tenant_id = a.tenant_id
             FROM (SELECT tenant_id FROM alerts WHERE incident_id = %s AND tenant_id <> 'default' ORDER BY ts LIMIT 1) a
            WHERE incidents.incident_id = %s AND incidents.tenant_id = 'default'""", (incident_id, incident_id)).rowcount > 0