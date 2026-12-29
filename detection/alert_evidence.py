"""Named evidence on alerts: an OPTIONAL `evidence` field, off unless GHOST_ALERT_EVIDENCE=1. Additive: nothing is removed or renamed, old alerts stay valid, and with the
switch off an alert is byte-identical to today's. Alerts are stored whole in alerts.raw_json (jsonb), so no migration is needed.

attach(alert, findings) copies the named evidence of Finding objects (detection/finding.py) into alert["evidence"], capped (MAX_ITEMS items, MAX_BYTES of JSON; extra items are
counted in evidence_truncated, never an error). An invalid Finding is skipped and counted, never raised: the alert must always go out."""
import json
import os

MAX_ITEMS = 10
MAX_BYTES = 4096


def enabled(env=None):
    return (env if env is not None else os.environ).get("GHOST_ALERT_EVIDENCE", "") == "1"


def attach(alert, findings):
    out, skipped, total = [], 0, 0
    for f in findings or ():
        try:
            f.validate()
        except Exception:
            skipped += 1
            continue
        for e in f.evidence:
            total += 1
            item = {"detector": f.detector, "kind": e.kind, "name": e.name}
            if e.event_ids:
                item["event_ids"] = list(e.event_ids)[:5]
            if len(out) < MAX_ITEMS and len(json.dumps(out + [item], separators=(",", ":"), default=str)) <= MAX_BYTES:
                out.append(item)
    if out:
        alert["evidence"] = out
        if total > len(out):
            alert["evidence_truncated"] = total - len(out)
    if skipped:
        alert["evidence_skipped"] = skipped
    return alert
