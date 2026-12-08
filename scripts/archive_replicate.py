#!/usr/bin/env python3
"""Replicate closed Parquet hour folders to S3-compatible object storage (blueprint section 06: manifests, checksums, encryption).

Dry run unless --apply. Source files are never modified or deleted. A folder is closed when its newest file has not changed
for QUIET_SECONDS and no .tmp file is present. Per file: sha256; the tenant is read from the file (one tenant per file, or the
file is refused); upload under <tenant>/<relative path> with SSE-C (customer-held key); read back and compare sha256 before it
counts. Per (tenant, folder) a manifest object lists every file with size, sha256 and rows; a local marker records the folder done.
"""
import argparse, datetime, hashlib, json, os, re, sys, time
from concurrent.futures import ThreadPoolExecutor

TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HOUR_RE = re.compile(r"^(?:alerts/)?\d{4}/\d{2}/\d{2}/\d{2}$")
QUIET_SECONDS = 2700


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def hour_folders(root):
    out = []
    for dp, dn, _ in os.walk(root):
        dn[:] = sorted(d for d in dn if not d.startswith("."))
        rel = os.path.relpath(dp, root).replace(os.sep, "/")
        if HOUR_RE.match(rel):
            out.append(rel)
            dn[:] = []
    return sorted(out)


def listing(folder):
    try:
        return sorted(os.listdir(folder))
    except OSError:
        return []


def parquet_files(folder):
    return [n for n in listing(folder) if n.endswith(".parquet")]


def is_closed(folder, now, quiet=QUIET_SECONDS):
    names = listing(folder)
    if any(n.endswith(".tmp") for n in names):
        return False
    pq_names = [n for n in names if n.endswith(".parquet")]
    if not pq_names:
        return False
    return max(os.path.getmtime(os.path.join(folder, n)) for n in pq_names) <= now - quiet


def inspect_file(path):
    """(tenant, rows). One tenant per file; none recorded -> _untenanted; several -> ValueError."""
    import pyarrow.parquet as pq
    pf = pq.ParquetFile(path)
    rows = pf.metadata.num_rows
    if "customer_id" not in pf.schema_arrow.names:
        return "_untenanted", rows
    vals = [v for v in pq.read_table(path, columns=["customer_id"]).column(0).unique().to_pylist() if v not in (None, "")]
    if not vals:
        return "_untenanted", rows
    if len(vals) > 1:
        raise ValueError("file holds %d tenants" % len(vals))
    return str(vals[0]), rows


def _missing(e):
    return str(getattr(e, "response", {}).get("Error", {}).get("Code", "")) in ("404", "NoSuchKey", "NotFound")


class Replicator:
    def __init__(self, s3, bucket, sse_key, root, state, inspect=inspect_file, lock_days=0, dry=True, workers=8, now=time.time):
        self.s3, self.bucket, self.root, self.state = s3, bucket, root, state
        self.sse = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": sse_key}
        self.inspect, self.lock_days, self.dry, self.workers, self.now = inspect, lock_days, dry, workers, now

    def _lock(self):
        if not self.lock_days:
            return {}
        until = datetime.datetime.fromtimestamp(self.now() + self.lock_days * 86400, datetime.timezone.utc)
        return {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": until}

    def _verify(self, key, sha, size):
        r = self.s3.get_object(Bucket=self.bucket, Key=key, **self.sse)
        h = hashlib.sha256()
        for chunk in r["Body"].iter_chunks(1 << 20):
            h.update(chunk)
        return h.hexdigest() == sha and r["ContentLength"] == size

    def _one(self, rel, folder, name):
        path = os.path.join(folder, name)
        try:
            tenant, rows = self.inspect(path)
            if not TENANT_RE.match(tenant):
                return {"file": name, "error": "unsafe tenant name"}
            size, sha = os.path.getsize(path), sha256_file(path)
            key = "%s/%s/%s" % (tenant, rel, name)
            try:
                h = self.s3.head_object(Bucket=self.bucket, Key=key, **self.sse)
                present = h["ContentLength"] == size and (h.get("Metadata") or {}).get("sha256") == sha
            except Exception as e:
                if not _missing(e):
                    raise
                present = False
            status = "present"
            if not present:
                if self.dry:
                    status = "would_upload"
                else:
                    extra = dict(self.sse, Metadata={"sha256": sha}, **self._lock())
                    self.s3.upload_file(path, self.bucket, key, ExtraArgs=extra)
                    if not self._verify(key, sha, size):
                        return {"file": name, "error": "read-back mismatch"}
                    status = "uploaded"
            return {"tenant": tenant, "file": name, "key": key, "size": size, "sha256": sha, "rows": rows, "status": status}
        except Exception as e:
            return {"file": name, "error": "%s: %s" % (type(e).__name__, str(e)[:120])}

    def marker(self, rel):
        return os.path.join(self.state, rel + ".json")

    def run_folder(self, rel):
        folder = os.path.join(self.root, rel)
        names = parquet_files(folder)
        with ThreadPoolExecutor(self.workers) as ex:
            res = list(ex.map(lambda n: self._one(rel, folder, n), names))
        errs = [r for r in res if "error" in r]
        cnt = lambda s: sum(1 for r in res if r.get("status") == s)
        summary = {"folder": rel, "files": len(names), "uploaded": cnt("uploaded"), "present": cnt("present"),
                   "would_upload": cnt("would_upload"), "error_count": len(errs), "errors": errs[:3]}
        if errs or self.dry:
            return summary
        try:
            by = {}
            for r in res:
                by.setdefault(r["tenant"], []).append(r)
            summary["manifests"] = []
            for tenant, items in sorted(by.items()):
                mkey = "%s/_manifests/%s.json" % (tenant, rel)
                body = json.dumps({"folder": rel, "tenant": tenant, "created": int(self.now()),
                                   "files": [{k: i[k] for k in ("file", "key", "size", "sha256", "rows")} for i in items]},
                                  sort_keys=True).encode()
                self.s3.put_object(Bucket=self.bucket, Key=mkey, Body=body, **self.sse, **self._lock())
                summary["manifests"].append(mkey)
            os.makedirs(os.path.dirname(self.marker(rel)), exist_ok=True)
            with open(self.marker(rel), "w") as f:
                json.dump(summary, f)
        except Exception as e:
            summary["error_count"] += 1
            summary["errors"].append({"error": "manifest/marker: %s: %s" % (type(e).__name__, str(e)[:120])})
        return summary

    def run(self, limit=None):
        out = []
        for rel in hour_folders(self.root):
            if os.path.exists(self.marker(rel)) or not is_closed(os.path.join(self.root, rel), self.now()):
                continue
            out.append(self.run_folder(rel))
            if limit and len(out) >= limit:
                break
        return out


def lag_report(root, state, now=None, threshold_h=3.0):
    """Closed hour folders that still have no matching replication marker, and how long the oldest has waited."""
    now = time.time() if now is None else now
    pending = []
    for rel in hour_folders(root):
        folder = os.path.join(root, rel)
        if not is_closed(folder, now):
            continue
        names = parquet_files(folder)
        try:
            with open(os.path.join(state, rel + ".json")) as f:
                done = json.load(f).get("files") == len(names)
        except (OSError, ValueError, AttributeError):
            done = False
        if done:
            continue
        newest = max(os.path.getmtime(os.path.join(folder, n)) for n in names)
        pending.append((now - newest, rel))
    pending.sort(reverse=True)
    oldest = pending[0][0] / 3600.0 if pending else 0.0
    return {"pending": len(pending), "oldest_hours": round(oldest, 2), "oldest": pending[0][1] if pending else None,
            "threshold_hours": threshold_h, "alert": bool(pending) and oldest > threshold_h, "checked_at": int(now)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default="/data/parquet")
    ap.add_argument("--state", default="/state")
    ap.add_argument("--bucket", default="ghostit-archive")
    ap.add_argument("--endpoint", default="http://objstore:8333")
    ap.add_argument("--creds", default="/s3.json")
    ap.add_argument("--keyfile", default="/k")
    ap.add_argument("--limit", type=int, default=0, help="max folders this run (0 = all)")
    ap.add_argument("--lock-days", type=int, default=0, help="GOVERNANCE object-lock retention in days (0 = none)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--region", default="us-east-1", help="S3 region of the target (cloud targets need their real one)")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--lag-alert-hours", type=float, default=3.0, help="ALERT when a closed folder has waited this long unreplicated")
    a = ap.parse_args(argv)
    import boto3
    from botocore.config import Config
    c = json.load(open(a.creds))["identities"][0]["credentials"][0]
    key = open(a.keyfile, "rb").read()
    if len(key) != 32:
        print("archive key must be 32 bytes"); return 2
    try:
        cfg = Config(request_checksum_calculation="when_required", response_checksum_validation="when_required")
    except TypeError:
        cfg = Config()
    s3 = boto3.client("s3", endpoint_url=a.endpoint, aws_access_key_id=c["accessKey"], aws_secret_access_key=c["secretKey"],
                      region_name=a.region, config=cfg)
    r = Replicator(s3, a.bucket, key, a.root, a.state, lock_days=a.lock_days, dry=not a.apply, workers=a.workers)
    res = r.run(limit=a.limit or None)
    for s in res:
        print(json.dumps(s))
    bad = sum(s["error_count"] for s in res)
    print("mode: %s | folders: %d | files: %d | uploaded: %d | present: %d | would_upload: %d | errors: %d" % (
        "APPLY" if a.apply else "DRY RUN", len(res), sum(s["files"] for s in res), sum(s["uploaded"] for s in res),
        sum(s["present"] for s in res), sum(s["would_upload"] for s in res), bad))
    lag = lag_report(a.root, a.state, threshold_h=a.lag_alert_hours)
    print("lag: pending=%d oldest_hours=%s oldest=%s threshold_hours=%s" % (lag["pending"], lag["oldest_hours"], lag["oldest"], lag["threshold_hours"]))
    if lag["alert"]:
        print("ALERT replication lag: %d closed hour folder(s) not replicated, oldest %s waited %.1f h (threshold %.1f h)" % (
            lag["pending"], lag["oldest"], lag["oldest_hours"], lag["threshold_hours"]))
    if a.apply:
        try:
            tmp = os.path.join(a.state, "lag.json.tmp")
            with open(tmp, "w") as f:
                json.dump(lag, f)
            os.replace(tmp, os.path.join(a.state, "lag.json"))
        except OSError as e:
            print("cannot write lag.json: %s" % e)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
