"""Read queries behind the dashboard API's incident views (PostgreSQL)."""


def incidents_payload(conn, limit=50, tenant=None) -> dict:
    """Same JSON shape /api/incidents has always returned."""
    limit = max(1, min(int(limit), 1000))
    rows = conn.execute(
        """SELECT incident_id, created_at, updated_at, host, severity, confidence, tactic_id, tactic_name,
                  technique_id, technique_name, alert_count, sources, summary, closed
           FROM incidents WHERE (%s::text IS NULL OR tenant_id = %s) ORDER BY updated_at DESC LIMIT %s""", (tenant, tenant, limit)).fetchall()
    incidents = [
        {"incident_id": r["incident_id"], "created_at": str(r["created_at"]), "updated_at": str(r["updated_at"]),
         "host": r["host"], "severity": r["severity"], "confidence": r["confidence"],
         "tactic_id": r["tactic_id"], "tactic_name": r["tactic_name"],
         "technique_id": r["technique_id"], "technique_name": r["technique_name"],
         "alert_count": r["alert_count"], "sources": r["sources"] or [],
         "summary": r["summary"], "closed": r["closed"]}
        for r in rows]
    return {"total": len(incidents), "incidents": incidents}


def open_counts(conn, tenant=None):
    """(open incidents, open critical incidents)."""
    r = conn.execute("SELECT count(*) FILTER (WHERE NOT closed) AS open_n, "
                     "count(*) FILTER (WHERE NOT closed AND severity = 'critical') AS crit_n FROM incidents "
                     "WHERE (%s::text IS NULL OR tenant_id = %s)", (tenant, tenant)).fetchone()
    return r["open_n"], r["crit_n"]
