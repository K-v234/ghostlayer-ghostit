#!/usr/bin/env python3
"""Sign a Ghost IT release: a manifest of file hashes, signed Ed25519 + ML-DSA-65 (same bundle format as trust/pqtrust.py).

  sign_release.py keygen --key-out RELEASE.key --anchor-out release-anchor.json
  sign_release.py sign   --key RELEASE.key --serial 12 --version 0.9.3 --out-dir OUT [--days 365] FILE [FILE ...]
  sign_release.py show   --manifest OUT/release-manifest.json

keygen writes the secret key file (owner-only) and the public anchor. The anchor goes to every endpoint (it is public). The secret key must
live on a machine that is NOT the platform VM, ideally sealed like the command keys; use a DIFFERENT key from the command-signing key.
sign writes release-manifest.json and release-manifest.sig.json; ship both with the files. The serial only ever goes up: an endpoint refuses a
release whose serial is lower than the one it already runs, so an old, validly signed release cannot be replayed.
The endpoint checks it with:  ghostit-pki verify-release --manifest ... --bundle ... --anchor ... --min-serial N --file NAME=PATH ...
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "trust"))
import pqtrust  # noqa: E402

SCHEMA = "ghostit-release-v1"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def make_manifest(files, serial, version, days=None, now=None):
    now = now or datetime.now(timezone.utc)
    if serial < 1:
        raise ValueError("serial must be at least 1")
    names = [os.path.basename(p) for p in files]
    if len(set(names)) != len(names):
        raise ValueError("two files have the same name")
    m = {"schema": SCHEMA, "serial": int(serial), "version": str(version), "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "files": {os.path.basename(p): sha256_file(p) for p in files}}
    if days:
        m["not_after"] = (now + timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps(m, sort_keys=True, indent=2).encode()


def write_new(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)   # never overwrite a key or a release
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("--key-out", required=True); k.add_argument("--anchor-out", required=True)
    s = sub.add_parser("sign"); s.add_argument("--key", required=True); s.add_argument("--serial", type=int, required=True)
    s.add_argument("--version", required=True); s.add_argument("--out-dir", required=True); s.add_argument("--days", type=int); s.add_argument("files", nargs="+")
    w = sub.add_parser("show"); w.add_argument("--manifest", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "keygen":
        kp = pqtrust.KeyPair.generate()
        write_new(a.key_out, kp.secret_blob(), 0o600)
        write_new(a.anchor_out, json.dumps({"ed25519": kp.ed_pub_raw.hex(), "mldsa65": kp.mldsa_pk.hex()}, indent=2).encode(), 0o644)
        print("key id %s: secret key in %s (keep it off the platform VM), public anchor in %s" % (kp.key_id, a.key_out, a.anchor_out))
    elif a.cmd == "sign":
        kp = pqtrust.KeyPair.from_secret_blob(open(a.key, "rb").read())
        for p in a.files:
            if not os.path.isfile(p):
                sys.exit("not a file: %s" % p)
        manifest = make_manifest(a.files, a.serial, a.version, a.days)
        os.makedirs(a.out_dir, exist_ok=True)
        write_new(os.path.join(a.out_dir, "release-manifest.json"), manifest, 0o644)
        write_new(os.path.join(a.out_dir, "release-manifest.sig.json"), json.dumps(pqtrust.sign(manifest, kp), indent=2).encode(), 0o644)
        print("signed release %s (serial %d, %d file(s)) with key %s" % (a.version, a.serial, len(a.files), kp.key_id))
    else:
        m = json.load(open(a.manifest))
        print("%s serial=%s version=%s created=%s not_after=%s" % (m.get("schema"), m.get("serial"), m.get("version"), m.get("created"), m.get("not_after", "-")))
        for n, h in sorted(m.get("files", {}).items()):
            print("  %s  %s" % (h, n))


if __name__ == "__main__":
    main()
