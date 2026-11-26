"""Operator tool for the agents' command-trust file (public keys only; edits are atomic).
  python -m control.trustctl list   --trust FILE
  python -m control.trustctl expire --trust FILE --signer ID --not-after 2026-12-31T00:00:00Z
  python -m control.trustctl revoke --trust FILE --signer ID
Agents reload the file when it changes (no restart): a revocation takes effect at their next poll.
Rotation: keygen a new signer into the file, point the command signer at it, then `expire` the old one after a grace period."""
import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

from control import signing


class TrustError(Exception):
    pass


def load(path):
    with open(path) as f:
        return json.load(f)


def save(path, trust):
    mode = os.stat(path).st_mode & 0o777
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".trust-")
    with os.fdopen(fd, "w") as f:
        json.dump(trust, f, indent=2, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _entry(trust, signer):
    if signer not in trust:
        raise TrustError("unknown signer %r" % signer)
    return trust[signer]


def set_expiry(trust, signer, not_after):
    entry = _entry(trust, signer)
    try:
        signing.parse_time(not_after)
    except Exception:
        raise TrustError("not-after must be an RFC 3339 time such as 2026-12-31T00:00:00Z")
    entry["not_after"] = not_after
    return trust


def revoke(trust, signer):
    _entry(trust, signer)["revoked"] = "true"
    return trust


def describe(trust):
    out = []
    for sid in sorted(trust):
        e = trust[sid]
        state = "REVOKED" if str(e.get("revoked", "")).lower() == "true" else "active"
        out.append("%-24s %-8s not_before=%s not_after=%s" % (sid, state, e.get("not_before", "-"), e.get("not_after", "-")))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="control.trustctl")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("list", "expire", "revoke"):
        p = sub.add_parser(name)
        p.add_argument("--trust", required=True)
        if name != "list":
            p.add_argument("--signer", required=True)
        if name == "expire":
            p.add_argument("--not-after", required=True)
    a = ap.parse_args(argv)
    try:
        trust = load(a.trust)
        if a.cmd == "list":
            print("\n".join(describe(trust)))
            return 0
        trust = revoke(trust, a.signer) if a.cmd == "revoke" else set_expiry(trust, a.signer, a.not_after)
        save(a.trust, trust)
    except (TrustError, OSError, ValueError) as e:
        sys.exit("trustctl: %s" % e)
    print("%s: signer %r updated in %s" % (a.cmd, a.signer, a.trust))
    return 0


if __name__ == "__main__":
    sys.exit(main())
