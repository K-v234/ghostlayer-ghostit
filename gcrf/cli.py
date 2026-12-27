"""Operator CLI.  python -m gcrf.cli <command>
  keygen --signer NAME --key-out FILE [--trust FILE]   new Ed25519 release key; the private key stays in FILE (mode 600)
  sign MANIFEST.json --key FILE                        writes MANIFEST.signed.json (offline, on the signing machine)
  publish SIGNED.json                                  verifies against the trust file, then stores the capsule
  list | revoke ID VERSION REASON | status [N] | approve RECOVERY_ID OPERATOR (two different platform operators; the second one completes it) | clear RESOURCE
  isolation-list [N] | isolation-propose TENANT ENDPOINT REASON --by WHO | isolation-approve ID WHO [NOTE] | isolation-deny ID WHO [NOTE]
  isolation-outcomes [N] | isolation-history [TENANT] | incident-windows [DAYS] | isolation-verdict OUTCOME_ID WHO true_positive|false_positive|unknown [NOTE]
  incident-verdict TENANT INCIDENT_ID WHO true_positive|false_positive|benign_admin_activity|needs_more_evidence|duplicate|unknown [NOTE] | gie-feedback TENANT | learn-report | learn-measure [--policy FILE] [--days N]
  explain TENANT INCIDENT_ID                           the story of one incident from the recorded facts (what was seen, who decided, what happened, what is unknown)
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
    il = sub.add_parser("isolation-list"); il.add_argument("n", nargs="?", type=int, default=20)
    ip_ = sub.add_parser("isolation-propose"); ip_.add_argument("tenant"); ip_.add_argument("endpoint"); ip_.add_argument("reason"); ip_.add_argument("--by", required=True)
    ia = sub.add_parser("isolation-approve"); ia.add_argument("proposal_id"); ia.add_argument("who"); ia.add_argument("note", nargs="?", default="")
    idn = sub.add_parser("isolation-deny"); idn.add_argument("proposal_id"); idn.add_argument("who"); idn.add_argument("note", nargs="?", default="")
    io = sub.add_parser("isolation-outcomes"); io.add_argument("n", nargs="?", type=int, default=10)
    iw = sub.add_parser("incident-windows"); iw.add_argument("days", nargs="?", type=int, default=30)
    ex_ = sub.add_parser("explain"); ex_.add_argument("tenant"); ex_.add_argument("incident_id")
    ih = sub.add_parser("isolation-history"); ih.add_argument("tenant", nargs="?", default=None)
    ev = sub.add_parser("incident-verdict"); ev.add_argument("tenant"); ev.add_argument("incident_id"); ev.add_argument("who"); ev.add_argument("verdict"); ev.add_argument("note", nargs="?", default="")
    ec = sub.add_parser("incident-confirm"); ec.add_argument("tenant"); ec.add_argument("incident_id"); ec.add_argument("who"); ec.add_argument("note", nargs="?", default="")
    lm = sub.add_parser("learn-measure"); lm.add_argument("--policy", default=""); lm.add_argument("--days", type=int, default=14)
    sub.add_parser("learn-report")
    pv = sub.add_parser("preview"); pv.add_argument("recovery_id")
    gf = sub.add_parser("gie-feedback"); gf.add_argument("tenant")
    iv = sub.add_parser("isolation-verdict"); iv.add_argument("outcome_id"); iv.add_argument("who"); iv.add_argument("verdict"); iv.add_argument("note", nargs="?", default="")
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
            status, text = store.approve_by_operator(args.recovery_id, args.who)
            print(status + ": " + text)
            if status == "refused":
                sys.exit(2)
        elif args.cmd == "incident-windows":
            import json as _json
            import ghostit_db
            with ghostit_db.connect() as cn:
                rows = cn.execute("SELECT extract(epoch FROM created_at) AS a, extract(epoch FROM GREATEST(updated_at, created_at)) AS b FROM incidents "
                                  "WHERE created_at > now() - make_interval(days => %s) ORDER BY created_at", (args.days,)).fetchall()
            print(_json.dumps([[float(r_["a"]), float(r_["b"])] for r_ in rows]))
        elif args.cmd == "preview":
            import ghostit_db
            from . import preview as PV
            try:
                with ghostit_db.connect() as cn:
                    print(PV.render(PV.preview(cn, args.recovery_id)))      # read-only
            except PV.PreviewError as e:
                sys.exit("refused: %s" % e)
        elif args.cmd == "explain":
            import ghostit_db
            from . import explain as X
            try:
                with ghostit_db.connect() as cn:
                    print(X.render(X.explain(cn, args.tenant, args.incident_id)))
            except X.ExplainError as e:
                sys.exit("refused: %s" % e)
        elif args.cmd == "isolation-history":
            import ghostit_db
            from . import history as H
            with ghostit_db.connect() as cn:
                for r_ in H.table(cn, args.tenant):
                    print("%s  %-8s cases=%s confirmed=%s false_alarm=%s unlabeled=%s" % (r_["tenant_id"], r_["technique"] or "-", r_["cases"], r_["tp"], r_["fp"], r_["unlabeled"]))
        elif args.cmd == "gie-feedback":
            # Read-only: which reviewed verdicts of this tenant could become training labels (GIE-08). Builds nothing, trains nothing.
            import ghostit_db
            from . import gie_feedback as GF
            with ghostit_db.connect() as cn:
                rep = GF.report(cn, args.tenant)
            print(json.dumps(rep, indent=2, sort_keys=True, default=str))
        elif args.cmd == "incident-verdict":
            import ghostit_db
            from . import incident_verdicts as IV
            try:
                with ghostit_db.connect() as cn:
                    IV.set_verdict(cn, args.tenant, args.incident_id, args.who, args.verdict, args.note)
                print("verdict recorded")
            except IV.VerdictError as e:
                sys.exit("refused: %s" % e)
        elif args.cmd == "incident-confirm":
            import ghostit_db
            from . import incident_verdicts as IV
            try:
                with ghostit_db.connect() as cn:
                    IV.confirm(cn, args.tenant, args.incident_id, args.who, args.note)
                print("confirmation recorded")
            except IV.VerdictError as e:
                sys.exit("refused: %s" % e)
        elif args.cmd == "learn-measure":
            # Read-only. Compares incidents per day before and after each suppression entry, and the share of incidents with a verdict.
            import ghostit_db
            from . import learn_measure as LM
            entries = []
            if args.policy:
                entries = (json.load(open(args.policy)).get("policy") or {}).get("entries") or []   # entries as written; validity is checked by detection/suppression.py verify
            with ghostit_db.connect() as cn:
                incs = [{"incident_id": r_["incident_id"], "tenant_id": r_["tenant_id"], "created_at": r_["created_at"], "rules": list(r_["rules"] or [])}
                        for r_ in cn.execute("SELECT i.incident_id, i.tenant_id, i.created_at, array_agg(DISTINCT split_part(a.comm, ':', 2)) FILTER (WHERE a.comm LIKE 'detection:%%') AS rules "
                                             "FROM incidents i LEFT JOIN alerts a ON a.incident_id = i.incident_id GROUP BY i.incident_id, i.tenant_id, i.created_at").fetchall()]
                vs = [{"incident_id": r_["incident_id"], "tenant_id": r_["tenant_id"], "rules": list(r_["rules"] or []), "verdict": r_["verdict"], "verdict_at": r_["verdict_at"]}
                      for r_ in cn.execute("SELECT incident_id, tenant_id, rules, verdict, verdict_at FROM incident_verdicts").fetchall()]
            print(LM.render(LM.measure(incs, entries, vs, window_days=args.days)))
        elif args.cmd == "learn-report":
            # Read-only: shows what the learning loop would DRAFT from the recorded verdicts. It changes nothing and signs nothing.
            import json
            import ghostit_db
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detection"))
            from . import incident_verdicts as IV, learn_proposals as LP
            with ghostit_db.connect() as cn:
                rows = IV.learning_rows(cn)
            rep = LP.propose(rows)
            print("labelled cases: %d (true positive %d, false positive %d)" % (
                len(rows), sum(1 for r_ in rows if r_["verdict"] == "true_positive"), sum(1 for r_ in rows if r_["verdict"] == "false_positive")))
            print(json.dumps(rep, indent=2, default=str))
        elif args.cmd in ("isolation-outcomes", "isolation-verdict"):
            import ghostit_db
            from . import outcomes as O
            try:
                with ghostit_db.connect() as cn:
                    if args.cmd == "isolation-outcomes":
                        for r_ in O.listing(cn, args.n):
                            print(r_["created_at"].strftime("%d %b %H:%M"), r_["outcome"].ljust(9), "verdict=%s" % (r_["verdict"] or "-"), r_["outcome_id"], "%s/%s" % (r_["tenant_id"], r_["endpoint_id"]))
                            print("   why:", r_["why"])
                    else:
                        O.set_verdict(cn, args.outcome_id, args.who, args.verdict, args.note)
                        print("verdict recorded")
            except O.OutcomeError as e:
                sys.exit("refused: %s" % e)
        elif args.cmd.startswith("isolation-"):
            from . import isolation_desk as D
            try:
                if args.cmd == "isolation-list":
                    for r_ in D.listing(args.n):
                        print(r_["created_at"].strftime("%d %b %H:%M:%S"), r_["status"].ljust(9), r_["source"].ljust(8), "%s/%s" % (r_["tenant_id"], r_["endpoint_id"]),
                              r_["proposal_id"], "by", r_["requested_by"], ("approved by " + r_["decided_by"]) if r_["decided_by"] else "", "|", r_["reason"][:80])
                elif args.cmd == "isolation-propose":
                    pid, created = D.propose(args.tenant, args.endpoint, args.by, args.reason, "operator")
                    print(("proposed " if created else "already open: ") + pid)
                elif args.cmd == "isolation-approve":
                    D.approve(args.proposal_id, args.who, args.note)
                    print("approved: GCRF will isolate the endpoint on its next cycle (simulation mode only records it)")
                else:
                    D.deny(args.proposal_id, args.who, args.note)
                    print("denied")
            except D.DeskError as e:
                sys.exit("refused: %s" % e)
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
