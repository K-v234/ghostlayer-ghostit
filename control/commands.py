"""Command store: signing at enqueue, policy check, delivery, execution state, audit.
Every function takes an open ghostit_db connection (one transaction per caller) like db/stores.py."""
import json
import uuid
from datetime import timedelta

from psycopg.types.json import Jsonb

from . import signing

# action classes the platform knows. 'risk' decides nothing by itself: the tenant policy decides what is allowed.
ACTIONS = {
    "ping": "read",
    "report_status": "read",
    "probe_collector": "read",
    "restart_collector": "service",
    "isolate_network": "disruptive",
    "release_isolation": "disruptive",
}
DEFAULT_ALLOWED = ("ping", "report_status", "probe_collector")      # with no active policy only read-only actions may be sent
POLICY_NAME = "command-policy"
MIN_TTL_S, MAX_TTL_S = 30, 86400
MAX_RESULT_BYTES = 16384
REDELIVER_AFTER_S = 30


class CommandError(ValueError):
    pass


class Signer:
    def __init__(self, signer_id, private_hex, mldsa_sk_hex=None):
        self.id, self._priv, self._pq = signer_id, private_hex, mldsa_sk_hex

    def sign(self, text):
        return signing.sign(text, self._priv, self._pq)


def audit(conn, command_id, tenant, endpoint, event, actor="", detail=None):
    conn.execute("INSERT INTO command_audit (command_id, tenant_id, endpoint_id, event, actor, detail) "
                 "VALUES (%s, %s, %s, %s, %s, %s)",
                 (uuid.UUID(str(command_id)) if command_id else None, tenant, endpoint, event, actor, Jsonb(detail or {})))


def effective_policy(conn, tenant):
    """(allowed action set, policy version). No active policy: read-only defaults at version 0."""
    row = conn.execute("SELECT version, body FROM policies WHERE tenant_id = %s AND name = %s AND active",
                       (tenant, POLICY_NAME)).fetchone()
    if row is None:
        return set(DEFAULT_ALLOWED), 0
    return {a for a in row["body"].get("allowed_actions", []) if a in ACTIONS}, row["version"]


def set_policy(conn, tenant, allowed, created_by=""):
    import stores
    bad = [a for a in allowed if a not in ACTIONS]
    if bad:
        raise CommandError("unknown action class: %s" % ", ".join(bad))
    return stores.publish_policy(conn, tenant, POLICY_NAME, {"allowed_actions": sorted(set(allowed))}, created_by)


def enqueue(conn, signer, tenant, endpoint, action, parameters=None, actor="", ttl_seconds=900,
            not_before_seconds=0, idempotency_key=None, verification=None):
    """Sign and queue one command. Returns the command id (the existing one when the idempotency key repeats)."""
    if action not in ACTIONS:
        raise CommandError("unknown action class %r" % action)
    if not (MIN_TTL_S <= ttl_seconds <= MAX_TTL_S):
        raise CommandError("ttl must be %d..%d seconds" % (MIN_TTL_S, MAX_TTL_S))
    if not (0 <= not_before_seconds < ttl_seconds):
        raise CommandError("not_before must be inside the validity window")
    if idempotency_key is not None and not signing.NAME.match(idempotency_key):
        raise CommandError("invalid idempotency key")
    ep = conn.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
    if ep is None:
        raise CommandError("unknown endpoint %s/%s" % (tenant, endpoint))
    if ep["status"] in ("revoked", "retired"):
        raise CommandError("endpoint is %s" % ep["status"])
    if ep["status"] == "isolated" and action != "release_isolation":
        raise CommandError("endpoint is isolated: only release_isolation may be sent")
    allowed, policy_version = effective_policy(conn, tenant)
    if action not in allowed:
        audit(conn, None, tenant, endpoint, "refused", actor, {"action": action, "reason": "not allowed by policy", "policy_version": policy_version})
        conn.commit()                                 # the refusal must be on record even though the caller's transaction now aborts
        raise CommandError("action %r is not allowed by the tenant's command policy (version %d)" % (action, policy_version))
    if idempotency_key:
        old = conn.execute("SELECT command_id FROM commands WHERE tenant_id = %s AND endpoint_id = %s AND idempotency_key = %s",
                           (tenant, endpoint, idempotency_key)).fetchone()
        if old:
            return str(old["command_id"])
    now = conn.execute("SELECT date_trunc('second', now()) AS t").fetchone()["t"]
    cid = str(uuid.uuid4())
    text = signing.build(
        command_id=cid, tenant_id=tenant, endpoint_id=endpoint, action_class=action,
        parameters=signing.check_parameters(parameters or {}), created_at=signing.iso(now),
        not_before=signing.iso(now + timedelta(seconds=not_before_seconds)),
        expires_at=signing.iso(now + timedelta(seconds=ttl_seconds)), policy_version=policy_version,
        actor=actor, idempotency_key=idempotency_key or "", verification=list(verification or []), signer=signer.id)
    env = json.loads(text)
    row = conn.execute(
        "INSERT INTO commands (command_id, tenant_id, endpoint_id, kind, payload, requested_by, expires_at, not_before, "
        "policy_version, idempotency_key, envelope, signature, signer) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING command_id",
        (cid, tenant, endpoint, action, Jsonb(env["parameters"]), actor, signing.parse_time(env["expires_at"]),
         signing.parse_time(env["not_before"]), policy_version, idempotency_key, text, signer.sign(text), signer.id)).fetchone()
    if row is None:                                   # lost a race on the idempotency key
        return str(conn.execute("SELECT command_id FROM commands WHERE tenant_id = %s AND endpoint_id = %s AND idempotency_key = %s",
                                (tenant, endpoint, idempotency_key)).fetchone()["command_id"])
    audit(conn, cid, tenant, endpoint, "enqueued", actor, {"action": action, "policy_version": policy_version, "expires_at": env["expires_at"]})
    return cid


def claim(conn, tenant, endpoint, limit=10, redeliver_after_s=REDELIVER_AFTER_S):
    """Due, unexpired, signed commands for one endpoint. A command delivered but never reported is delivered again
    after redeliver_after_s: the agent de-duplicates by command_id and every action is idempotent."""
    # Policy and endpoint state are checked again at delivery time: a command queued before the tenant tightened its
    # policy, or before the endpoint was isolated, must not be delivered under the old decision.
    allowed, policy_version = effective_policy(conn, tenant)
    ep = conn.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
    isolated = bool(ep) and ep["status"] == "isolated"
    permitted = sorted(a for a in allowed if not isolated or a == "release_isolation")
    gone = conn.execute(
        "UPDATE commands SET status = 'cancelled', completed_at = now(), result = %s "
        "WHERE tenant_id = %s AND endpoint_id = %s AND envelope IS NOT NULL AND expires_at > now() "
        "AND (status = 'queued' OR (status = 'sent' AND sent_at < now() - make_interval(secs => %s))) "
        "AND NOT (kind = ANY(%s)) RETURNING command_id, kind",
        (Jsonb({"reason": "no longer allowed by policy or endpoint state"}), tenant, endpoint, float(redeliver_after_s), permitted)).fetchall()
    for r in gone:
        audit(conn, r["command_id"], tenant, endpoint, "withheld", "control",
              {"action": r["kind"], "policy_version": policy_version, "endpoint_isolated": isolated})
    rows = conn.execute(
        """WITH c AS (
               UPDATE commands SET status = 'sent', sent_at = now()
               WHERE command_id IN (
                   SELECT command_id FROM commands
                   WHERE tenant_id = %s AND endpoint_id = %s AND envelope IS NOT NULL AND expires_at > now()
                     AND (not_before IS NULL OR not_before <= now())
                     AND (status = 'queued' OR (status = 'sent' AND sent_at < now() - make_interval(secs => %s)))
                   ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED)
               RETURNING command_id, envelope, signature, signer, created_at)
           SELECT * FROM c ORDER BY created_at""", (tenant, endpoint, float(redeliver_after_s), limit)).fetchall()
    for r in rows:
        audit(conn, r["command_id"], tenant, endpoint, "delivered")
    return rows


OUTCOME_STATE = {"succeeded": "done", "failed": "failed", "rejected": "rejected"}


def unmet_verification(envelope_text, result):
    """Names in the signed envelope's verification list that the agent's result does not prove (result["verified"][name] is True).
    [] when the envelope requires nothing."""
    try:
        names = json.loads(envelope_text or "{}").get("verification") or []
    except (ValueError, AttributeError):
        return []
    proof = result.get("verified") if isinstance(result, dict) else None
    proof = proof if isinstance(proof, dict) else {}
    return [n for n in names if isinstance(n, str) and proof.get(n) is not True]


def complete(conn, tenant, endpoint, command_id, outcome, result_json=""):
    """'recorded', 'duplicate' (same outcome already stored) or 'refused' (not this endpoint's command, wrong state, bad id)."""
    if outcome not in OUTCOME_STATE:
        return "refused"
    try:
        cid = uuid.UUID(str(command_id))
    except ValueError:
        return "refused"
    try:
        result = json.loads(result_json[:MAX_RESULT_BYTES]) if result_json else None
    except ValueError:
        result = {"raw": result_json[:512]}
    if len(result_json or "") > MAX_RESULT_BYTES:
        result = {"truncated": True}
    if outcome == "succeeded":
        env_row = conn.execute("SELECT envelope FROM commands WHERE command_id = %s AND tenant_id = %s AND endpoint_id = %s",
                               (cid, tenant, endpoint)).fetchone()
        unmet = unmet_verification(env_row["envelope"] if env_row else "", result)
        if unmet:  # the signed contract was not proven: a self-reported success is not enough
            outcome = "failed"
            result = dict(result) if isinstance(result, dict) else {}
            result["verification_failed"] = unmet
            result["reason"] = "verification contract not met"
    state = OUTCOME_STATE[outcome]
    row = conn.execute(
        "UPDATE commands SET status = %s, completed_at = now(), result = %s WHERE command_id = %s AND tenant_id = %s "
        "AND endpoint_id = %s AND status = 'sent' RETURNING command_id",
        (state, Jsonb(result), cid, tenant, endpoint)).fetchone()
    if row:
        audit(conn, cid, tenant, endpoint, outcome, "agent", {"result": result})
        return "recorded"
    cur = conn.execute("SELECT status FROM commands WHERE command_id = %s AND tenant_id = %s AND endpoint_id = %s",
                       (cid, tenant, endpoint)).fetchone()
    if cur and cur["status"] == state:
        return "duplicate"
    audit(conn, cid, tenant, endpoint, "refused", "agent", {"reason": "report for a command that is not awaiting a result",
                                                           "state": cur["status"] if cur else "unknown"})
    return "refused"


def cancel(conn, tenant, endpoint, command_id, actor=""):
    ok = conn.execute("UPDATE commands SET status = 'cancelled', completed_at = now() WHERE command_id = %s AND tenant_id = %s "
                      "AND endpoint_id = %s AND status IN ('queued', 'sent')", (uuid.UUID(str(command_id)), tenant, endpoint)).rowcount == 1
    if ok:
        audit(conn, command_id, tenant, endpoint, "cancelled", actor)
    return ok


def expire(conn):
    rows = conn.execute("UPDATE commands SET status = 'expired', completed_at = now() WHERE status IN ('queued', 'sent') "
                        "AND expires_at < now() RETURNING command_id, tenant_id, endpoint_id").fetchall()
    for r in rows:
        audit(conn, r["command_id"], r["tenant_id"], r["endpoint_id"], "expired")
    return len(rows)
