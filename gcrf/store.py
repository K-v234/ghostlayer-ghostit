"""PostgreSQL persistence for GCRF. Every function uses its own short transaction (ghostit_db.connect)."""
import json

import ghostit_db
from psycopg.types.json import Jsonb

OPEN_STATES = ("started", "awaiting_approval", "approved", "running")
FAIL_STATES = ("rolled_back", "isolated", "aborted", "interrupted")


def _c():
    return ghostit_db.connect()


# ---- capsules -----------------------------------------------------------------------------------
def publish_capsule(manifest, signatures, sha256):
    with _c() as c:
        c.execute(
            "INSERT INTO gcrf_capsules (capsule_id, version, manifest, signatures, manifest_sha256, signer) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (capsule_id, version) DO NOTHING",
            (manifest["capsule_id"], manifest["version"], Jsonb(manifest), Jsonb(signatures), sha256, manifest["signer"]))
        row = c.execute("SELECT manifest_sha256 FROM gcrf_capsules WHERE capsule_id = %s AND version = %s",
                        (manifest["capsule_id"], manifest["version"])).fetchone()
    if row["manifest_sha256"] != sha256:
        raise ValueError("capsule %s %s is already published with different content: bump the version"
                         % (manifest["capsule_id"], manifest["version"]))


def active_capsules(component=None):
    with _c() as c:
        rows = c.execute("SELECT manifest, signatures, manifest_sha256 FROM gcrf_capsules WHERE NOT revoked "
                         "ORDER BY capsule_id, version").fetchall()
    return [r for r in rows if component is None or r["manifest"].get("scope", {}).get("component") == component]


def revoke_capsule(capsule_id, version, reason):
    with _c() as c:
        return c.execute("UPDATE gcrf_capsules SET revoked = true, revoked_reason = %s "
                         "WHERE capsule_id = %s AND version = %s", (reason, capsule_id, version)).rowcount == 1


def list_capsules():
    with _c() as c:
        return c.execute("SELECT capsule_id, version, signer, revoked, published_at FROM gcrf_capsules "
                         "ORDER BY capsule_id, version").fetchall()


# ---- leases with fencing tokens ---------------------------------------------------------------------
def acquire_lease(resource, holder, ttl_s):
    """Fencing token, or None if another holder's lease is still alive."""
    with _c() as c:
        r = c.execute(
            "INSERT INTO gcrf_leases (resource, holder, fencing_token, acquired_at, expires_at) "
            "VALUES (%s, %s, nextval('gcrf_fencing_seq'), now(), now() + make_interval(secs => %s)) "
            "ON CONFLICT (resource) DO UPDATE SET holder = EXCLUDED.holder, fencing_token = EXCLUDED.fencing_token, "
            "acquired_at = now(), expires_at = EXCLUDED.expires_at WHERE gcrf_leases.expires_at < now() "
            "RETURNING fencing_token", (resource, holder, float(ttl_s))).fetchone()
    return r["fencing_token"] if r else None


def lease_valid(resource, holder, token):
    with _c() as c:
        return c.execute("SELECT 1 FROM gcrf_leases WHERE resource = %s AND holder = %s AND fencing_token = %s "
                         "AND expires_at > now()", (resource, holder, token)).fetchone() is not None


def release_lease(resource, holder, token):
    with _c() as c:
        return c.execute("DELETE FROM gcrf_leases WHERE resource = %s AND holder = %s AND fencing_token = %s",
                         (resource, holder, token)).rowcount == 1


# ---- recovery transactions / recovery memory -----------------------------------------------------------
def new_recovery(tenant, resource, capsule, fingerprint, simulated, state="started", attempt=1, reason=""):
    with _c() as c:
        return str(c.execute(
            "INSERT INTO gcrf_recoveries (tenant_id, resource, capsule_id, capsule_version, state, fingerprint, "
            "simulated, attempt, reason) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING recovery_id",
            (tenant, resource, capsule["capsule_id"] if capsule else None, capsule["version"] if capsule else None,
             state, Jsonb(fingerprint), simulated, attempt, reason)).fetchone()["recovery_id"])


def log_stage(rid, n, name, ok, detail=None, state=None, token=None):
    entry = {"stage": n, "name": name, "ok": bool(ok), "at": None, "detail": detail or {}}
    with _c() as c:
        entry["at"] = c.execute("SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS t").fetchone()["t"]
        c.execute("UPDATE gcrf_recoveries SET stages = stages || %s, state = COALESCE(%s, state), "
                  "fencing_token = COALESCE(%s, fencing_token) WHERE recovery_id = %s",
                  (Jsonb([json.loads(json.dumps(entry, default=str))]), state, token, rid))


def finish(rid, state, reason=""):
    with _c() as c:
        c.execute("UPDATE gcrf_recoveries SET state = %s, reason = %s, finished_at = now(), "
                  "time_to_recovery_s = CASE WHEN %s = 'committed' THEN EXTRACT(EPOCH FROM now() - started_at) END "
                  "WHERE recovery_id = %s", (state, reason, state, rid))


def get_recovery(rid):
    with _c() as c:
        return c.execute("SELECT * FROM gcrf_recoveries WHERE recovery_id = %s", (rid,)).fetchone()


def approve(rid, who):
    who = (who or "").strip()
    if not who:
        return False                                  # an approval must name its approver
    with _c() as c:
        return c.execute("UPDATE gcrf_recoveries SET state = 'approved', approved_by = %s "
                         "WHERE recovery_id = %s AND state = 'awaiting_approval'", (who, rid)).rowcount == 1


def approved_recoveries():
    with _c() as c:
        return c.execute("SELECT * FROM gcrf_recoveries WHERE state = 'approved' ORDER BY started_at").fetchall()


def interrupted_candidates(older_than_s):
    with _c() as c:
        return c.execute("SELECT recovery_id, resource, capsule_id FROM gcrf_recoveries WHERE state IN ('started', 'running') "
                         "AND started_at < now() - make_interval(secs => %s)", (float(older_than_s),)).fetchall()


def history(resource, capsule_id, limit=20):
    with _c() as c:
        return c.execute(
            "SELECT state, simulated, cleared, EXTRACT(EPOCH FROM now() - started_at)::float8 AS age_s FROM gcrf_recoveries "
            "WHERE resource = %s AND capsule_id = %s AND state NOT IN ('awaiting_approval', 'approved', 'escalated', 'no_capsule') "
            "ORDER BY started_at DESC LIMIT %s", (resource, capsule_id, limit)).fetchall()


def count_recent(tenant=None, seconds=3600):
    with _c() as c:
        return c.execute(
            "SELECT count(*) AS n FROM gcrf_recoveries WHERE NOT simulated AND started_at > now() - make_interval(secs => %s) "
            "AND state NOT IN ('awaiting_approval', 'approved', 'escalated', 'no_capsule') AND (%s::text IS NULL OR tenant_id = %s)",
            (float(seconds), tenant, tenant)).fetchone()["n"]


def recent_state(resource, states, seconds):
    with _c() as c:
        return c.execute("SELECT 1 FROM gcrf_recoveries WHERE resource = %s AND state = ANY(%s) "
                         "AND started_at > now() - make_interval(secs => %s)", (resource, list(states), float(seconds))).fetchone() is not None


def clear_failures(resource):
    with _c() as c:
        return c.execute("UPDATE gcrf_recoveries SET cleared = true WHERE resource = %s AND NOT cleared", (resource,)).rowcount


# ---- circuit breakers ----------------------------------------------------------------------------------
def breaker(capsule_id):
    with _c() as c:
        return c.execute("SELECT state, failures, EXTRACT(EPOCH FROM now() - opened_at)::float8 AS open_s "
                         "FROM gcrf_breakers WHERE capsule_id = %s", (capsule_id,)).fetchone()


def breaker_record(capsule_id, ok, threshold):
    with _c() as c:
        if ok:
            c.execute("INSERT INTO gcrf_breakers (capsule_id, state, failures) VALUES (%s, 'closed', 0) "
                      "ON CONFLICT (capsule_id) DO UPDATE SET state = 'closed', failures = 0, opened_at = NULL", (capsule_id,))
        else:
            c.execute("INSERT INTO gcrf_breakers (capsule_id, state, failures, opened_at) "
                      "VALUES (%s, CASE WHEN 1 >= %s THEN 'open' ELSE 'closed' END, 1, CASE WHEN 1 >= %s THEN now() END) "
                      "ON CONFLICT (capsule_id) DO UPDATE SET failures = gcrf_breakers.failures + 1, "
                      "state = CASE WHEN gcrf_breakers.failures + 1 >= %s THEN 'open' ELSE gcrf_breakers.state END, "
                      "opened_at = CASE WHEN gcrf_breakers.failures + 1 >= %s THEN now() ELSE gcrf_breakers.opened_at END",
                      (capsule_id, threshold, threshold, threshold, threshold))
