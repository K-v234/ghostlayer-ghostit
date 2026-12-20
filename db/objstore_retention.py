"""Retention for the object-store copy of the Parquet archive (same periods as the archive writer: raw 90 days, alerts 365 days).

Keys are <tenant>/YYYY/MM/DD/HH/<file> (raw) or <tenant>/alerts/YYYY/MM/DD/HH/<file> (alerts); every hour folder also has a manifest
<tenant>/_manifests/[alerts/]YYYY/MM/DD/HH.json. An hour is expired once its END plus the retention period is in the past. Every version
and delete marker of an expired key is deleted (the bucket is versioned). A key that does not match these patterns is never touched.
Governance locks are NOT bypassed: a locked version is counted as locked and kept until its lock ends. Dry run unless --apply.
Refuses (deletes nothing) when more than half of all versions would go, which means a wrong clock or a wrong pattern, unless --force.
Standard library only; reuses the S3 client of objstore_erase.py. Run through scripts/objstore_retention.sh.
"""
import argparse
import datetime
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import objstore_erase as oe  # noqa: E402

_TENANT = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}"
_HOUR = r"(?P<alerts>alerts/)?(?P<y>\d{4})/(?P<m>\d{2})/(?P<d>\d{2})/(?P<h>\d{2})"
DATA_RE = re.compile(r"^(?P<tenant>%s)/%s/[^/]+$" % (_TENANT, _HOUR))
MANIFEST_RE = re.compile(r"^(?P<tenant>%s)/_manifests/%s\.json$" % (_TENANT, _HOUR))
MIN_DAYS = 7


def parse_key(key):
    """(kind, hour start as UTC datetime) for an archive key, or None when the key does not match."""
    m = DATA_RE.match(key) or MANIFEST_RE.match(key)
    if not m:
        return None
    try:
        hour = datetime.datetime(int(m["y"]), int(m["m"]), int(m["d"]), int(m["h"]), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    return ("alert" if m["alerts"] else "raw"), hour


def is_expired(kind, hour, now, raw_days, alert_days):
    days = alert_days if kind == "alert" else raw_days
    end = hour + datetime.timedelta(hours=1)
    return now >= end + datetime.timedelta(days=days)


def settings(env=None):
    e = os.environ if env is None else env
    raw, alert = int(e.get("GHOST_RETENTION_RAW_DAYS", "90")), int(e.get("GHOST_RETENTION_ALERT_DAYS", "365"))
    if raw < MIN_DAYS or alert < MIN_DAYS:
        raise ValueError("retention periods must be at least %d days" % MIN_DAYS)
    return raw, alert


def classify(items, now, raw_days, alert_days):
    expired, unmatched = [], 0
    for i in items:
        p = parse_key(i["key"])
        if p is None:
            unmatched += 1
        elif is_expired(p[0], p[1], now, raw_days, alert_days):
            expired.append((p[0], i))
    return expired, unmatched


def _delete(s3, bucket, key, version_id):
    """Plain delete of one version (no governance bypass). Returns 'deleted', 'locked' or 'error'."""
    st, _ = s3._req("DELETE", "/%s/%s" % (bucket, key), [("versionId", version_id)], {})
    if st in (200, 204, 404):
        return "deleted"
    return "locked" if st == 403 else "error"


def run(s3, bucket, now, raw_days, alert_days, apply=False, force=False, max_fraction=0.5):
    items = s3.list_versions(bucket, "")
    expired, unmatched = classify(items, now, raw_days, alert_days)
    res = {"versions": len(items), "expired": len(expired), "expired_raw": sum(1 for k, _ in expired if k == "raw"),
           "expired_alert": sum(1 for k, _ in expired if k == "alert"), "unmatched": unmatched,
           "raw_days": raw_days, "alert_days": alert_days}
    if items and len(expired) > max_fraction * len(items) and not force:
        res.update(status="refused", reason="more than %d%% of all versions would be deleted; check the clock and the periods, then use --force if it is right" % int(max_fraction * 100))
        return res
    if not apply:
        res["status"] = "dry_run"
        return res
    done = locked = errors = 0
    for _, i in expired:
        r = _delete(s3, bucket, i["key"], i["version_id"])
        done += r == "deleted"; locked += r == "locked"; errors += r == "error"
    res.update(deleted=done, locked=locked, errors=errors)
    if done:
        left, _ = classify(s3.list_versions(bucket, ""), now, raw_days, alert_days)
        res["left_expired"] = len(left)
        if len(left) != locked + errors:
            res["errors"] += 1
    res["status"] = "done" if not res["errors"] else "failed"
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--creds", default="/s3.json")
    ap.add_argument("--endpoint", default=os.environ.get("GHOST_OBJSTORE_ENDPOINT", "http://objstore:8333"))
    ap.add_argument("--bucket", default=os.environ.get("GHOST_OBJSTORE_BUCKET", "ghostit-archive"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    try:
        raw, alert = settings()
    except ValueError as ex:
        print(json.dumps({"status": "failed", "reason": str(ex)}))
        return 2
    c = json.load(open(a.creds))["identities"][0]["credentials"][0]
    s3 = oe.S3(a.endpoint, c["accessKey"], c["secretKey"])
    now = datetime.datetime.fromtimestamp(time.time(), datetime.timezone.utc)
    res = run(s3, a.bucket, now, raw, alert, apply=a.apply, force=a.force)
    print(json.dumps(res, sort_keys=True))
    return 0 if res["status"] in ("dry_run", "done") else 1


if __name__ == "__main__":
    sys.exit(main())
