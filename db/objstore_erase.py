"""Erasing one tenant from the object-store archive (blueprint section 06 / DPDP erasure), standard library only.

Deletes every version, delete marker and manifest under <tenant>/ in the archive bucket (the bucket is versioned, so deleting
only the current version would leave the data readable), bypassing governance retention, then lists again: anything left is a failure.
Tenant ids must start with a letter or digit (so '_untenanted' is never a target) and the prefix always ends with '/'
(customer-1 never matches customer-10). Runs inside a service that can reach the store and has its credentials file.
"""
import datetime
import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_Q = "-_.~"
EMPTY = hashlib.sha256(b"").hexdigest()


def _hm(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4(method, host, path, query, headers, payload_hash, access, secret, region, service, amz_date):
    day = amz_date[:8]
    h = {k.lower(): str(v).strip() for k, v in headers.items()}
    h["host"], h["x-amz-date"], h["x-amz-content-sha256"] = host, amz_date, payload_hash
    names = sorted(h)
    canon_headers = "".join("%s:%s\n" % (k, h[k]) for k in names)
    signed = ";".join(names)
    cq = "&".join("%s=%s" % (urllib.parse.quote(k, safe=_Q), urllib.parse.quote(v, safe=_Q)) for k, v in sorted(query))
    creq = "\n".join([method, urllib.parse.quote(path, safe="/" + _Q), cq, canon_headers, signed, payload_hash])
    scope = "%s/%s/%s/aws4_request" % (day, region, service)
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = _hm(_hm(_hm(_hm(("AWS4" + secret).encode(), day), region), service), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (access, scope, signed, sig)
    return h


class S3:
    def __init__(self, endpoint, access, secret, region="us-east-1", timeout=30):
        self.endpoint, self.access, self.secret, self.region, self.timeout = endpoint.rstrip("/"), access, secret, region, timeout

    def _req(self, method, path, query=(), headers=None):
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        h = sigv4(method, urllib.parse.urlsplit(self.endpoint).netloc, path, list(query), headers or {}, EMPTY,
                  self.access, self.secret, self.region, "s3", now)
        h.pop("host", None)
        url = self.endpoint + urllib.parse.quote(path, safe="/" + _Q)
        if query:
            url += "?" + "&".join("%s=%s" % (urllib.parse.quote(k, safe=_Q), urllib.parse.quote(v, safe=_Q)) for k, v in sorted(query))
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method=method, headers=h), timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def list_versions(self, bucket, prefix):
        out, km, vm = [], None, None
        while True:
            q = [("versions", ""), ("prefix", prefix)]
            if km: q.append(("key-marker", km))
            if vm: q.append(("version-id-marker", vm))
            st, body = self._req("GET", "/" + bucket, q)
            if st != 200:
                raise RuntimeError("list failed: HTTP %d %s" % (st, body[:120]))
            root = ET.fromstring(body)
            for el in root:
                tag = el.tag.split("}")[-1]
                if tag in ("Version", "DeleteMarker"):
                    d = {c.tag.split("}")[-1]: (c.text or "") for c in el}
                    out.append({"key": d.get("Key", ""), "version_id": d.get("VersionId") or "null", "marker": tag == "DeleteMarker"})
            if (root.findtext("{*}IsTruncated") or "").lower() != "true":
                return out
            km, vm = root.findtext("{*}NextKeyMarker"), root.findtext("{*}NextVersionIdMarker")
            if not km:
                return out

    def delete_version(self, bucket, key, version_id):
        st, body = self._req("DELETE", "/%s/%s" % (bucket, key), [("versionId", version_id)],
                             {"x-amz-bypass-governance-retention": "true"})
        if st not in (200, 204, 404):
            raise RuntimeError("delete failed: HTTP %d %s" % (st, body[:120]))


def erase_tenant(s3, bucket, tenant, dry_run=False):
    if not TENANT.match(tenant or ""):
        raise ValueError("unsafe tenant id")
    prefix = tenant + "/"
    items = [i for i in s3.list_versions(bucket, prefix) if i["key"].startswith(prefix)]
    keys = len({i["key"] for i in items})
    if dry_run:
        return {"status": "dry_run", "versions": len(items), "keys": keys}
    for i in items:
        s3.delete_version(bucket, i["key"], i["version_id"])
    left = [i for i in s3.list_versions(bucket, prefix) if i["key"].startswith(prefix)]
    if left:
        return {"status": "failed", "reason": "%d versions still present after the delete" % len(left), "deleted": len(items) - len(left)}
    return {"status": "done", "versions": len(items), "keys": keys}


def erase_from_config(cfg_path, tenant, dry_run=False):
    c = json.load(open(cfg_path))["identities"][0]["credentials"][0]
    s3 = S3(os.environ.get("GHOST_OBJSTORE_ENDPOINT", "http://objstore:8333"), c["accessKey"], c["secretKey"])
    return erase_tenant(s3, os.environ.get("GHOST_OBJSTORE_BUCKET", "ghostit-archive"), tenant, dry_run)
