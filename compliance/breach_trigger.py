# compliance/breach_trigger.py
# STATUS: wired behind two switches that are OFF by default (CMP-04). Nothing is registered or sent unless the operator turns them on.
#
# What it does: when a named person marks an incident of their tenant as a TRUE POSITIVE and the incident is high or critical, it
# records a pending breach (breach_records) for that tenant's data protection officer. That is the only trigger. A detection alone,
# or a model's score, never registers a breach: a mistaken notice to a regulator cannot be taken back.
#
#   GHOST_BREACH_REGISTER=1   record the pending breach on a true-positive verdict (default off)
#   GHOST_BREACH_SEND=1       let compliance/breach_send.py email the pending ones (default off; see breach_send.py)
#   GHOST_DPO_MAP             JSON file {"<tenant id>": "dpo@example.com"} (default /etc/ghostit/dpo.json); no entry = nothing registered
#
# Whether an incident is a notifiable personal data breach is a legal judgement. The verdict says "this was a real incident"; it does
# not say that personal data was affected. Have the notice wording and the two switches reviewed before turning them on.
import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone

log = logging.getLogger(__name__)

NOTIFIABLE_SEVERITIES = ("high", "critical")
NOTIFY_SLA = timedelta(hours=72)


def _on(env, key):
    return str(env.get(key, "0")).strip() == "1"


def dpo_email_for(tenant, env=None):
    """The configured DPO address of this tenant, or None (missing file, bad JSON, no entry, or not an address)."""
    env = os.environ if env is None else env
    path = env.get("GHOST_DPO_MAP", "/etc/ghostit/dpo.json")
    try:
        with open(path) as f:
            m = json.load(f)
    except (OSError, ValueError):
        return None
    v = m.get(tenant) if isinstance(m, dict) else None
    if isinstance(v, str) and v.count("@") == 1 and " " not in v.strip() and "\n" not in v:
        return v.strip()
    return None


def maybe_register(conn, tenant, incident_id, verdict, who, store, env=None, now=None):
    """Called after a verdict was recorded. Returns a short reason: "registered:<breach id>" or why nothing was registered.
    Never raises into the caller's verdict; the caller wraps this in try/except as well."""
    env = os.environ if env is None else env
    if not _on(env, "GHOST_BREACH_REGISTER"):
        return "off"
    if verdict != "true_positive":
        return "verdict is not true_positive"
    inc = conn.execute("SELECT host, severity, technique_id FROM incidents WHERE incident_id = %s AND tenant_id = %s",
                       (incident_id, tenant)).fetchone()
    if inc is None:
        return "no such incident"
    sev = str(inc["severity"] or "").lower()
    if sev not in NOTIFIABLE_SEVERITIES:
        return "severity %s is below the notifiable level" % (sev or "unknown")
    dpo = dpo_email_for(tenant, env)
    if not dpo:
        log.warning("breach not registered for incident %s: no DPO address configured for tenant %s", incident_id, tenant)
        return "no DPO address for this tenant"
    if store.breach_for_incident(conn, incident_id):
        return "already registered"
    now = now or datetime.now(timezone.utc)
    r = {
        "breach_id": str(uuid.uuid4()), "incident_id": incident_id, "customer_id": tenant, "dpo_email": dpo,
        "detected_at": now, "notified_at": None, "notification_due": now + NOTIFY_SLA, "severity": sev,
        "summary": ("Incident %s on host %s (%s) was confirmed as a true positive by %s. Whether personal data was affected must be "
                    "assessed by the data fiduciary." % (incident_id, inc["host"] or "-", inc["technique_id"] or "-", who)),
        "notified": False,
    }
    store.add_breach(conn, r)
    log.warning("breach registered: %s (incident %s, tenant %s); notification due %s", r["breach_id"], incident_id, tenant,
                r["notification_due"].isoformat())
    return "registered:" + r["breach_id"]
