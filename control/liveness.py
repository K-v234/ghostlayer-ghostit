"""Tenant-attributed "agent silent" alerts, raised from this service's own record of when each endpoint last checked in.

The endpoint's tenant and id come from its client certificate (see service.py), so unlike the pipeline's heartbeat watchdog the
alert is tied to the customer. One alert per silence episode: the alert id carries the endpoint's last check-in time, so repeats
are ignored and a later silence (after a fresh check-in) is a new alert.
Environment: GHOST_CTL_SILENT_S (180; 0 disables), GHOST_CTL_SILENT_WINDOW_S (86400: endpoints silent for longer are not re-alerted)."""
import os
from datetime import datetime, timedelta, timezone

import stores

SOURCE = "control_liveness"


def silent_endpoints(conn, now, silent_s, window_s):
    return conn.execute(
        "SELECT tenant_id, endpoint_id, hostname, last_seen FROM endpoints "
        "WHERE status = 'active' AND last_seen < %s AND last_seen > %s",
        (now - timedelta(seconds=silent_s), now - timedelta(seconds=window_s))).fetchall()


def raise_silent_alerts(conn, now=None, silent_s=None, window_s=None):
    """Number of new alerts raised."""
    silent_s = int(os.environ.get("GHOST_CTL_SILENT_S", 180)) if silent_s is None else silent_s
    window_s = int(os.environ.get("GHOST_CTL_SILENT_WINDOW_S", 86400)) if window_s is None else window_s
    if silent_s <= 0:
        return 0
    now = now or datetime.now(timezone.utc)
    new = 0
    for r in silent_endpoints(conn, now, silent_s, window_s):
        ls = r["last_seen"]
        age = int((now - ls).total_seconds())
        row = {
            "alert_id": "silent:%s:%s:%d" % (r["tenant_id"], r["endpoint_id"], int(ls.timestamp())),
            "tenant_id": r["tenant_id"], "source": SOURCE, "severity": "high", "ts": now.isoformat(),
            "host": r.get("hostname") or r["endpoint_id"] if hasattr(r, "get") else r["endpoint_id"],
            "comm": "ghost-agent", "event_type": "agent_silent",
            "reason": "Agent silent: no command-channel check-in for %d s" % age,
            "raw_json": {"customer_id": r["tenant_id"], "endpoint_id": r["endpoint_id"], "last_seen": ls.isoformat(), "silent_s": age},
        }
        if stores.upsert_alert(conn, row):
            new += 1
    if new:
        conn.commit()
    return new


_CLOSE_SQL = (
    "UPDATE incidents i SET closed = true, updated_at = now() FROM alerts a, endpoints e "
    "WHERE i.window_type = 'liveness' AND NOT i.closed AND a.incident_id = i.incident_id AND a.source = %s "
    "AND e.tenant_id = a.tenant_id AND e.endpoint_id = a.raw_json->>'endpoint_id' AND e.last_seen >= %s")


def sync_incidents(conn, now=None, silent_s=None):
    """(opened, closed). Every silence alert gets one incident with the same id, so the incident views show it.
    An incident is created once and never reopened (an operator may have closed it); it closes by itself when the endpoint
    checks in again within the silence threshold."""
    silent_s = int(os.environ.get("GHOST_CTL_SILENT_S", 180)) if silent_s is None else silent_s
    if silent_s <= 0:
        return 0, 0
    now = now or datetime.now(timezone.utc)
    rows = conn.execute(
        "SELECT alert_id, tenant_id, host, ts, reason, severity FROM alerts "
        "WHERE source = %s AND incident_id IS NULL AND ts > %s", (SOURCE, now - timedelta(days=7))).fetchall()
    opened = 0
    for a in rows:
        iid = a["alert_id"]
        if not conn.execute("SELECT 1 FROM incidents WHERE incident_id = %s", (iid,)).fetchone():
            ts = a["ts"].isoformat() if hasattr(a["ts"], "isoformat") else str(a["ts"])
            stores.upsert_incident(conn, {
                "incident_id": iid, "tenant_id": a["tenant_id"], "created_at": ts, "updated_at": ts,
                "host": a["host"] or "", "severity": a["severity"], "confidence": 1.0, "window_type": "liveness",
                "tactic_id": "", "tactic_name": "", "technique_id": "", "technique_name": "",
                "alert_count": 1, "alert_ids": [iid], "sources": [SOURCE], "summary": a["reason"], "closed": False})
            opened += 1
        conn.execute("UPDATE alerts SET incident_id = %s WHERE alert_id = %s AND incident_id IS NULL", (iid, iid))
    closed = conn.execute(_CLOSE_SQL, (SOURCE, now - timedelta(seconds=silent_s))).rowcount
    if rows or closed:
        conn.commit()
    return opened, closed
