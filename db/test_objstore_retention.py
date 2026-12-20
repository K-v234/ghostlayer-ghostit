"""Offline test of objstore_retention (a fake S3; no network, no database)."""
import datetime
import sys

import objstore_retention as r

UTC = datetime.timezone.utc
res = []


def check(name, ok):
    print(("PASS  " if ok else "FAIL  ") + name)
    res.append(bool(ok))


class Fake:
    def __init__(self, keys, locked=()):
        self.items = [{"key": k, "version_id": "v1", "marker": False} for k in keys]
        self.locked, self.deletes = set(locked), []

    def list_versions(self, bucket, prefix):
        return [dict(i) for i in self.items if i["key"].startswith(prefix)]

    def _req(self, method, path, query=(), headers=None):
        key = path.split("/", 2)[2]
        if key in self.locked:
            return 403, b"locked"
        self.deletes.append(key)
        self.items = [i for i in self.items if i["key"] != key]
        return 204, b""


NOW = datetime.datetime(2027, 2, 1, 12, 0, tzinfo=UTC)
OLD_RAW = "customer-test-001/2026/10/30/10/a.parquet"                   # ends 2026-10-30 11:00, +90 d = 2027-01-28
NEW_RAW = "customer-test-001/2026/11/10/10/b.parquet"                   # +90 d = 2027-02-08
OLD_ALERT = "customer-test-001/alerts/2025/12/31/23/c.parquet"          # ends 2026-01-01, +365 d = 2027-01-01
NEW_ALERT = "customer-test-001/alerts/2026/02/10/10/d.parquet"
OLD_MAN = "customer-test-001/_manifests/2026/10/30/10.json"
OLD_MAN_ALERT = "_untenanted/_manifests/alerts/2025/12/31/23.json"
STRAY = ["notes.txt", "customer-test-001/readme", "customer-test-001/2026/13/01/00/x.parquet", "customer-test-001/2026/10/30/10/sub/x.parquet"]

p = r.parse_key(OLD_RAW)
check("parse raw key", p and p[0] == "raw" and p[1] == datetime.datetime(2026, 10, 30, 10, tzinfo=UTC))
p = r.parse_key(OLD_ALERT)
check("parse alert key", p and p[0] == "alert" and p[1].hour == 23)
check("parse manifests (raw and alert, _untenanted)", r.parse_key(OLD_MAN)[0] == "raw" and r.parse_key(OLD_MAN_ALERT)[0] == "alert")
check("stray and invalid keys do not parse", all(r.parse_key(k) is None for k in STRAY))

h = datetime.datetime(2026, 10, 30, 10, tzinfo=UTC)
end90 = h + datetime.timedelta(hours=1, days=90)
check("raw expires exactly at hour end + 90 d", r.is_expired("raw", h, end90, 90, 365))
check("raw is kept one second earlier", not r.is_expired("raw", h, end90 - datetime.timedelta(seconds=1), 90, 365))
check("alerts use 365 d, not 90 d", not r.is_expired("alert", h, end90, 90, 365) and r.is_expired("alert", h, h + datetime.timedelta(hours=1, days=365), 90, 365))

keys = [OLD_RAW, NEW_RAW, OLD_ALERT, NEW_ALERT, OLD_MAN, OLD_MAN_ALERT] + STRAY
f = Fake(keys)
d = r.run(f, "b", NOW, 90, 365, apply=False)
check("dry run: status, counts, nothing deleted", d["status"] == "dry_run" and d["expired"] == 4 and d["expired_raw"] == 2 and d["expired_alert"] == 2 and d["unmatched"] == 4 and not f.deletes)

f = Fake(keys)
d = r.run(f, "b", NOW, 90, 365, apply=True, max_fraction=0.9)
check("apply deletes exactly the expired data and manifests", d["status"] == "done" and d["deleted"] == 4 and sorted(f.deletes) == sorted([OLD_RAW, OLD_ALERT, OLD_MAN, OLD_MAN_ALERT]))
check("unexpired and stray keys survive", {i["key"] for i in f.items} == {NEW_RAW, NEW_ALERT, *STRAY})
check("second run finds nothing to do", r.run(f, "b", NOW, 90, 365, apply=True)["expired"] == 0)

f = Fake([OLD_RAW, OLD_ALERT, NEW_RAW])
d = r.run(f, "b", NOW, 90, 365, apply=True)
check("more than half expiring is refused and deletes nothing", d["status"] == "refused" and not f.deletes)
d = r.run(f, "b", NOW, 90, 365, apply=True, force=True)
check("--force overrides the guard", d["status"] == "done" and d["deleted"] == 2)

f = Fake([OLD_RAW, NEW_RAW, NEW_ALERT, NEW_RAW.replace("b.", "e.")], locked=[OLD_RAW])
d = r.run(f, "b", NOW, 90, 365, apply=True)
check("a locked version is kept and counted, not forced", d["locked"] == 1 and d["deleted"] == 0 and any(i["key"] == OLD_RAW for i in f.items) and d["status"] == "done")

check("defaults 90 and 365", r.settings({}) == (90, 365))
check("env periods are used", r.settings({"GHOST_RETENTION_RAW_DAYS": "30", "GHOST_RETENTION_ALERT_DAYS": "400"}) == (30, 400))
try:
    r.settings({"GHOST_RETENTION_RAW_DAYS": "3"}); ok = False
except ValueError:
    ok = True
check("a period under 7 days is refused", ok)
print("%d passed, %d failed" % (sum(res), len(res) - sum(res)))
sys.exit(0 if all(res) else 1)
