"""Operator CLI for the command channel.  python -m control.cli <command>
  keygen --signer ID --key-out FILE --trust FILE     new Ed25519 COMMAND key (not the capsule release key); the public
                                                     half is written into the trust file that agents are given
  policy TENANT ACTION[,ACTION...]                   publish the tenant's command policy (default: ping, report_status only)
  enqueue TENANT ENDPOINT ACTION --key FILE --signer ID [--params JSON] [--actor NAME] [--ttl S] [--idem KEY]
  list [TENANT ENDPOINT]                             recent commands | cancel ID TENANT ENDPOINT | audit ID | endpoints
  revoke TENANT ENDPOINT WHO [REASON]                cut an endpoint off (control service now, gateway after sync-revoked)
  reinstate TENANT ENDPOINT WHO [REASON]             lift a revocation | sync-revoked [FILE]  write the gateway's deny list (GHOST_REVOKED_FILE)"""
import argparse
import json
import os
import sys

from . import commands, revocation, signing


def main(argv=None):
    ap = argparse.ArgumentParser(prog="control")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("--signer", required=True); k.add_argument("--key-out", required=True); k.add_argument("--trust", required=True); k.add_argument("--hybrid", action="store_true")
    p = sub.add_parser("policy"); p.add_argument("tenant"); p.add_argument("actions"); p.add_argument("--actor", default="cli")
    e = sub.add_parser("enqueue"); e.add_argument("tenant"); e.add_argument("endpoint"); e.add_argument("action")
    e.add_argument("--key", required=True); e.add_argument("--signer", required=True); e.add_argument("--params", default="{}")
    e.add_argument("--actor", default="cli"); e.add_argument("--ttl", type=int, default=900); e.add_argument("--idem")
    l = sub.add_parser("list"); l.add_argument("tenant", nargs="?"); l.add_argument("endpoint", nargs="?"); l.add_argument("-n", type=int, default=10)
    c = sub.add_parser("cancel"); c.add_argument("command_id"); c.add_argument("tenant"); c.add_argument("endpoint")
    a = sub.add_parser("audit"); a.add_argument("command_id")
    sub.add_parser("endpoints")
    rv = sub.add_parser("revoke"); rv.add_argument("tenant"); rv.add_argument("endpoint"); rv.add_argument("who"); rv.add_argument("reason", nargs="?", default="")
    ri = sub.add_parser("reinstate"); ri.add_argument("tenant"); ri.add_argument("endpoint"); ri.add_argument("who"); ri.add_argument("reason", nargs="?", default="")
    sr = sub.add_parser("sync-revoked"); sr.add_argument("file", nargs="?", default=os.environ.get("GHOST_REVOKED_FILE", ""))
    args = ap.parse_args(argv)

    if args.cmd == "keygen":
        if os.path.exists(args.key_out):
            sys.exit("refusing to overwrite %s" % args.key_out)
        priv, pub = signing.generate_keypair()
        with os.fdopen(os.open(args.key_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(priv + "\n")
        trust = json.load(open(args.trust)) if os.path.exists(args.trust) else {}
        trust[args.signer] = {"ed25519": pub}
        if args.hybrid:
            pq_sk, pq_pk = signing.generate_mldsa_keypair()
            with os.fdopen(os.open(args.key_out + ".mldsa", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(pq_sk + "\n")
            trust[args.signer]["ml-dsa-65"] = pq_pk
        json.dump(trust, open(args.trust, "w"), indent=2, sort_keys=True)
        print("command key written to %s (keep it off the control service); public key added to %s for signer %r" % (args.key_out, args.trust, args.signer))
        return
    import ghostit_db
    with ghostit_db.connect() as conn:
        if args.cmd == "policy":
            v = commands.set_policy(conn, args.tenant, [x for x in args.actions.split(",") if x], args.actor)
            print("policy %s version %d: %s" % (commands.POLICY_NAME, v, args.actions))
        elif args.cmd == "enqueue":
            try:
                # a hybrid signer (trust entry with ml-dsa-65) needs BOTH halves; the second key sits next to the first as <key>.mldsa.
                # Without it the signature is Ed25519-only, which agents refuse as a downgrade (bad_signature).
                pq = open(args.key + ".mldsa").read().strip() if os.path.exists(args.key + ".mldsa") else None
                cid = commands.enqueue(conn, commands.Signer(args.signer, open(args.key).read().strip(), pq), args.tenant, args.endpoint,
                                       args.action, json.loads(args.params), args.actor, args.ttl, idempotency_key=args.idem)
            except commands.CommandError as ex:
                sys.exit("refused: %s" % ex)
            print("queued", cid)
        elif args.cmd == "list":
            q, par = "SELECT command_id, tenant_id, endpoint_id, kind, status, created_at, result FROM commands", []
            if args.tenant:
                q += " WHERE tenant_id = %s AND endpoint_id = %s"; par += [args.tenant, args.endpoint]
            for r in conn.execute(q + " ORDER BY created_at DESC LIMIT %s", par + [args.n]).fetchall():
                print(r["created_at"].strftime("%H:%M:%S"), r["status"].ljust(9), r["kind"].ljust(18), "%s/%s" % (r["tenant_id"], r["endpoint_id"]),
                      r["command_id"], json.dumps(r["result"]) if r["result"] else "")
        elif args.cmd == "cancel":
            print("cancelled" if commands.cancel(conn, args.tenant, args.endpoint, args.command_id, "cli") else "not cancellable")
        elif args.cmd == "audit":
            for r in conn.execute("SELECT at, event, actor, detail FROM command_audit WHERE command_id = %s ORDER BY audit_id", (args.command_id,)).fetchall():
                print(r["at"].strftime("%H:%M:%S.%f")[:-3], r["event"].ljust(10), r["actor"].ljust(8), json.dumps(r["detail"]))
        elif args.cmd in ("revoke", "reinstate", "sync-revoked"):
            try:
                if args.cmd == "revoke":
                    prev = revocation.revoke(conn, args.tenant, args.endpoint, args.who, args.reason)
                    print("revoked %s/%s (was %s). Run sync-revoked so the gateway refuses it too." % (args.tenant, args.endpoint, prev))
                elif args.cmd == "reinstate":
                    revocation.reinstate(conn, args.tenant, args.endpoint, args.who, args.reason)
                    print("reinstated %s/%s. Run sync-revoked to lift it at the gateway." % (args.tenant, args.endpoint))
                else:
                    if not args.file:
                        sys.exit("give the file path or set GHOST_REVOKED_FILE")
                    ents = revocation.db_entries(conn)
                    print("%s: %d revoked endpoint(s), file %s" % (args.file, len(ents), "updated" if revocation.sync(args.file, ents) else "already current"))
            except revocation.RevocationError as ex:
                sys.exit("refused: %s" % ex)
        elif args.cmd == "endpoints":
            for r in conn.execute("SELECT tenant_id, endpoint_id, hostname, platform, agent_version, status, last_seen FROM endpoints ORDER BY last_seen DESC").fetchall():
                print(r["tenant_id"], r["endpoint_id"], r["hostname"], r["platform"], r["agent_version"], r["status"], r["last_seen"].strftime("%H:%M:%S"))


if __name__ == "__main__":
    main()
