"""Operator CLI.  python -m gcrf.cli <command>
  keygen --signer NAME --key-out FILE [--trust FILE]   new Ed25519 release key; the private key stays in FILE (mode 600)
  sign MANIFEST.json --key FILE                        writes MANIFEST.signed.json (offline, on the signing machine)
  publish SIGNED.json                                  verifies against the trust file, then stores the capsule
  list | revoke ID VERSION REASON | status [N] | approve RECOVERY_ID WHO | clear RESOURCE
  release-isolation TENANT ENDPOINT                    lift a network isolation (new repair lease; the agent must confirm)"""
import argparse
import json
import os
import sys

from . import capsule as C


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gcrf")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("--signer", required=True); k.add_argument("--key-out", required=True)
    k.add_argument("--trust", default=C.DEFAULT_TRUST)
    s = sub.add_parser("sign"); s.add_argument("manifest"); s.add_argument("--key", required=True)
    p = sub.add_parser("publish"); p.add_argument("signed")
    sub.add_parser("list")
    r = sub.add_parser("revoke"); r.add_argument("capsule_id"); r.add_argument("version"); r.add_argument("reason")
    st = sub.add_parser("status"); st.add_argument("n", nargs="?", type=int, default=10)
    a = sub.add_parser("approve"); a.add_argument("recovery_id"); a.add_argument("who")
    c = sub.add_parser("clear"); c.add_argument("resource")
    ri = sub.add_parser("release-isolation"); ri.add_argument("tenant"); ri.add_argument("endpoint")
    args = ap.parse_args(argv)

    if args.cmd == "keygen":
        if os.path.exists(args.key_out):
            sys.exit("refusing to overwrite %s" % args.key_out)
        priv, pub = C.generate_keypair()
        fd = os.open(args.key_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(priv + "\n")
        trust = C.load_trust(args.trust)
        trust[args.signer] = {"ed25519": pub}
        with open(args.trust, "w") as f:
            json.dump(trust, f, indent=2, sort_keys=True)
            f.write("\n")
        print("private key written to %s (keep it off the server, back it up); public key trusted for signer %r" % (args.key_out, args.signer))
    elif args.cmd == "sign":
        m = json.load(open(args.manifest))
        sig = C.sign(m, open(args.key).read().strip())
        out = args.manifest[:-5] + ".signed.json" if args.manifest.endswith(".json") else args.manifest + ".signed.json"
        json.dump({"manifest": m, "signatures": sig}, open(out, "w"), indent=2, sort_keys=True)
        print("signed ->", out, "sha256", C.digest(m)[:16])
    else:
        from . import store
        if args.cmd == "publish":
            d = json.load(open(args.signed))
            C.validate(d["manifest"])
            if not C.verify(d["manifest"], d["signatures"], C.load_trust()):
                sys.exit("signature does not verify against the trust file: not published")
            store.publish_capsule(d["manifest"], d["signatures"], C.digest(d["manifest"]))
            print("published", d["manifest"]["capsule_id"], d["manifest"]["version"])
        elif args.cmd == "list":
            for r_ in store.list_capsules():
                print(r_["capsule_id"], r_["version"], r_["signer"], "REVOKED" if r_["revoked"] else "active")
        elif args.cmd == "revoke":
            print("revoked" if store.revoke_capsule(args.capsule_id, args.version, args.reason) else "not found")
        elif args.cmd == "status":
            import ghostit_db
            with ghostit_db.connect() as cn:
                for r_ in cn.execute("SELECT recovery_id, resource, capsule_id, state, simulated, reason, started_at "
                                     "FROM gcrf_recoveries ORDER BY started_at DESC LIMIT %s", (args.n,)).fetchall():
                    print(r_["started_at"].strftime("%H:%M:%S"), r_["state"], "(sim)" if r_["simulated"] else "", r_["resource"], r_["recovery_id"], r_["reason"][:90])
        elif args.cmd == "approve":
            print("approved" if store.approve(args.recovery_id, args.who) else "not awaiting approval")
        elif args.cmd == "release-isolation":
            from .endpoint import EndpointAdapter
            from .executor import CommandChannel
            ch = CommandChannel.from_env()
            if ch is None:
                sys.exit("no command key available (unseal it first)")
            EndpointAdapter(args.tenant, args.endpoint, ch, None).release_isolation()
            print("isolation released and confirmed by the agent")
        elif args.cmd == "clear":
            print("cleared", store.clear_failures(args.resource), "rows")


if __name__ == "__main__":
    main()
