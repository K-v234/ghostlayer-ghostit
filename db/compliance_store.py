"""PostgreSQL access for the DPDP compliance records (consent, breach, erasure).

Every function takes a connection from ghostit_db.connect() (dict rows); commit is the caller's `with`.
"""

_BREACH_COLS = ("breach_id, incident_id, customer_id, dpo_email, detected_at, notified_at, "
                "notification_due, severity, summary, notified")
_CONSENT_COLS = "consent_id, customer_id, entity, purpose, granted, granted_at, expires_at, revoked_at"
_ERASURE_COLS = "erasure_id, customer_id, requested_at, completed_at, rows_deleted, status"


# ---------------------------------------------------------------- consent
def add_consent(conn, r: dict):
    conn.execute("INSERT INTO consent_records (" + _CONSENT_COLS + ") VALUES "
                 "(%(consent_id)s, %(customer_id)s, %(entity)s, %(purpose)s, %(granted)s, "
                 "%(granted_at)s, %(expires_at)s, %(revoked_at)s)", r)


def revoke_consent(conn, consent_id, when) -> bool:
    return conn.execute("UPDATE consent_records SET granted = false, revoked_at = %s WHERE consent_id = %s",
                        (when, consent_id)).rowcount > 0


def latest_active_consent(conn, customer_id, purpose):
    return conn.execute(
        "SELECT granted, expires_at FROM consent_records "
        "WHERE customer_id = %s AND purpose = %s AND revoked_at IS NULL "
        "ORDER BY granted_at DESC LIMIT 1", (customer_id, purpose)).fetchone()


def consents_for(conn, customer_id):
    return conn.execute("SELECT " + _CONSENT_COLS + " FROM consent_records WHERE customer_id = %s "
                        "ORDER BY granted_at DESC", (customer_id,)).fetchall()


# ---------------------------------------------------------------- breach notification
def add_breach(conn, r: dict):
    conn.execute("INSERT INTO breach_records (" + _BREACH_COLS + ") VALUES "
                 "(%(breach_id)s, %(incident_id)s, %(customer_id)s, %(dpo_email)s, %(detected_at)s, "
                 "%(notified_at)s, %(notification_due)s, %(severity)s, %(summary)s, %(notified)s)", r)


def pending_breaches(conn):
    return conn.execute("SELECT " + _BREACH_COLS + " FROM breach_records WHERE NOT notified "
                        "ORDER BY notification_due").fetchall()


def mark_breach_notified(conn, breach_id, when) -> bool:
    return conn.execute("UPDATE breach_records SET notified = true, notified_at = %s WHERE breach_id = %s",
                        (when, breach_id)).rowcount > 0


def pending_breach_count(conn) -> int:
    return conn.execute("SELECT count(*) AS n FROM breach_records WHERE NOT notified").fetchone()["n"]


def breach_for_incident(conn, incident_id):
    """The breach record of this incident, or None (one incident is registered at most once)."""
    return conn.execute("SELECT breach_id FROM breach_records WHERE incident_id = %s LIMIT 1", (incident_id,)).fetchone()


def breaches_for(conn, customer_id):
    return conn.execute("SELECT " + _BREACH_COLS + " FROM breach_records WHERE customer_id = %s "
                        "ORDER BY detected_at", (customer_id,)).fetchall()


# ---------------------------------------------------------------- erasure
def start_erasure(conn, r: dict):
    conn.execute("INSERT INTO erasure_records (" + _ERASURE_COLS + ") VALUES "
                 "(%(erasure_id)s, %(customer_id)s, %(requested_at)s, %(completed_at)s, "
                 "%(rows_deleted)s, %(status)s)", r)


def finish_erasure(conn, erasure_id, rows, when, status="complete", detail=None):
    from psycopg.types.json import Jsonb
    conn.execute("UPDATE erasure_records SET status = %s, completed_at = %s, rows_deleted = %s, detail = %s "
                 "WHERE erasure_id = %s", (status, when, rows, Jsonb(detail or {}), erasure_id))
    return erasure_row(conn, erasure_id)


def erasure_row(conn, erasure_id):
    return conn.execute("SELECT " + _ERASURE_COLS + " FROM erasure_records WHERE erasure_id = %s",
                        (erasure_id,)).fetchone()


def erasures_for(conn, customer_id):
    return conn.execute("SELECT " + _ERASURE_COLS + " FROM erasure_records WHERE customer_id = %s "
                        "ORDER BY requested_at", (customer_id,)).fetchall()


def mark_erasure_running(conn, erasure_id):
    """Written just before the stores are touched. A record that is still 'pending' with this mark was started and never finished
    (the process died): it is safe to re-run. A pending record WITHOUT the mark is waiting for a second approver and must not be run."""
    conn.execute("UPDATE erasure_records SET detail = COALESCE(detail, '{}'::jsonb) || jsonb_build_object('running_since', now()::text) "
                 "WHERE erasure_id = %s AND status = 'pending'", (erasure_id,))


def failed_erasures(conn, limit=20, stale_minutes=30):
    """Erasures that ended 'failed' (a store was down or a step errored), and ones that were started and never finished (a crash).
    Re-running is safe: every step deletes what is still there."""
    return conn.execute("SELECT " + _ERASURE_COLS + " FROM erasure_records WHERE status = 'failed' "
                        "OR (status = 'pending' AND detail ? 'running_since' AND (detail->>'running_since')::timestamptz < now() - make_interval(mins => %s)) "
                        "ORDER BY requested_at LIMIT %s", (stale_minutes, limit)).fetchall()


def erase_customer(conn, customer_id) -> dict:
    """Delete a customer's alerts, incidents, consent records, isolation cases and GCRF recovery records in ONE transaction (all or nothing).
    Alerts and incidents belong to a customer through tenant_id; the host column is a machine name and says nothing about ownership.
    Isolation cases (proposals and their outcomes: machine, reason, approver, verdict) and recovery records are the customer's response history: erased.
    Kept on purpose: breach records and the erasure audit trail (legal records), the endpoint list and the command audit (security records; the
    erasure record lists them as retained)."""
    with conn.transaction():
        a = conn.execute("DELETE FROM alerts WHERE tenant_id = %s", (customer_id,)).rowcount
        i = conn.execute("DELETE FROM incidents WHERE tenant_id = %s", (customer_id,)).rowcount
        c = conn.execute("DELETE FROM consent_records WHERE customer_id = %s", (customer_id,)).rowcount
        o = conn.execute("DELETE FROM response_outcomes WHERE tenant_id = %s", (customer_id,)).rowcount        # before proposals (foreign key)
        p = conn.execute("DELETE FROM isolation_proposals WHERE tenant_id = %s", (customer_id,)).rowcount
        r = conn.execute("DELETE FROM gcrf_recoveries WHERE tenant_id = %s", (customer_id,)).rowcount
        fu = conn.execute("DELETE FROM fl_updates WHERE client_id IN (SELECT client_id FROM fl_clients WHERE tenant_id = %s)", (customer_id,)).rowcount   # before clients (foreign key)
        fc = conn.execute("DELETE FROM fl_clients WHERE tenant_id = %s", (customer_id,)).rowcount
    return {"alerts": a, "incidents": i, "consents": c, "isolation_outcomes": o, "isolation_proposals": p, "recoveries": r,
            "federated_updates": fu, "federated_clients": fc}
