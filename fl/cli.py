"""Federation admin.  python -m fl.cli keygen PATH | make-reference ... | enroll CLIENT TENANT PUBFILE | revoke CLIENT | status
keygen writes the private key (mode 0600) to PATH and the public key to PATH.pub. Private keys never go into the database."""
import argparse
import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

from fl import features, merkle, refstore   # noqa: E402


def keygen(path):
    if os.path.exists(path):
        sys.exit("refusing to overwrite " + path)
    priv, pub = merkle.generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(priv + "\n")
    with open(path + ".pub", "w") as f:
        f.write(pub + "\n")
    print("wrote %s (private, 0600) and %s.pub" % (path, path))


def make_reference(a):
    ch = features.ClickHouse()
    ids, X, flagged = features.windows(ch, a.tenant, boot_epoch=a.boot, since=a.since)
    keep = ~flagged
    if a.exclude_labels:
        keep &= ~features.label_windows(ids, features.load_labels(a.exclude_labels))[0]
    if a.until is not None:
        keep &= (ids + 1) * features.WINDOW_S <= a.until
    X = X[keep]
    if len(X) < 20:
        sys.exit("only %d benign windows in that period; a reference needs at least 20" % len(X))
    ds = merkle.ReferenceDataset(X, [0] * len(X), ["synthetic"] * len(X), a.version)   # stand-in until redteam / darpa_tc sets are curated
    sig = ds.sign(open(a.key).read().strip())
    refstore.save(ds, a.out, sig)
    print("reference %s: %d benign windows, root %s..., signed" % (a.version, len(X), ds.merkle_root()[:16]))


def evaluate_models(versions, X, attack, phases):
    """versions: [(version, params, norm_mean, norm_std)]. AUROC of reconstruction error, attack windows vs benign windows, per version."""
    from fl import model
    d = X.shape[1]
    out = []
    for v, params, mean, std in versions:
        h = (len(params) - d) // (2 * d + 1)
        spec = model.Spec(d, h)
        s = model.scores(spec, np.asarray(params, dtype=np.float64), (X - mean) / std)
        row = {"version": v, "auroc": model.auroc(s[~attack], s[attack]), "phases": {}}
        for n in sorted({p for p in phases[attack]}):
            row["phases"][n] = model.auroc(s[~attack], s[phases == n])
        out.append(row)
    return out


def evaluate(a):
    import ghostit_db
    ch = features.ClickHouse()
    ids, X, _ = features.windows(ch, a.tenant, boot_epoch=a.boot, since=a.since)
    attack, phases = features.label_windows(ids, features.load_labels(a.labels))
    benign_ok = ~attack & ((ids * 2) >= a.test_from)             # held-out benign: after the period the sidecars trained on
    keep = attack | benign_ok
    X, attack, phases = X[keep], attack[keep], phases[keep]
    with ghostit_db.connect() as c:
        rows = c.execute("SELECT model_version, params, norm_mean, norm_std FROM fl_models ORDER BY model_version").fetchall()
    versions = [(r["model_version"], np.frombuffer(bytes(r["params"]), "<f8"), np.frombuffer(bytes(r["norm_mean"]), "<f8"),
                 np.frombuffer(bytes(r["norm_std"]), "<f8")) for r in rows]
    print("held-out windows: %d attack, %d benign (after epoch %d)" % (attack.sum(), (~attack).sum(), a.test_from))
    for r in evaluate_models(versions, X, attack, phases):
        print("model v%-2d AUROC %.3f   %s" % (r["version"], r["auroc"], "  ".join("%s %.3f" % kv for kv in r["phases"].items())))


def enroll(client_id, tenant, pubfile):
    import ghostit_db
    from psycopg.types.json import Jsonb
    pub = open(pubfile).read().strip()
    bytes.fromhex(pub)
    with ghostit_db.connect() as c:
        c.execute("INSERT INTO fl_clients (client_id, tenant_id, public_key) VALUES (%s,%s,%s) ON CONFLICT (client_id) DO UPDATE "
                  "SET public_key = EXCLUDED.public_key, tenant_id = EXCLUDED.tenant_id, status = 'active'", (client_id, tenant, pub))
        c.execute("INSERT INTO fl_events (event, client_id, detail) VALUES ('client_registered', %s, %s)", (client_id, Jsonb({"tenant": tenant})))
    print("enrolled %s for tenant %s" % (client_id, tenant))


def revoke(client_id):
    import ghostit_db
    with ghostit_db.connect() as c:
        n = c.execute("UPDATE fl_clients SET status = 'revoked' WHERE client_id = %s", (client_id,)).rowcount
        if n:
            c.execute("INSERT INTO fl_events (event, client_id) VALUES ('client_revoked', %s)", (client_id,))
    print("revoked %s" % client_id if n else "no such client")


def status():
    import ghostit_db
    with ghostit_db.connect() as c:
        print("clients:")
        for r in c.execute("SELECT client_id, tenant_id, status FROM fl_clients ORDER BY client_id").fetchall():
            print("  %-16s tenant %-16s %s" % (r["client_id"], r["tenant_id"], r["status"]))
        print("models:")
        for r in c.execute("SELECT model_version, left(params_sha256, 12) AS h, round_id, created_at FROM fl_models ORDER BY model_version").fetchall():
            print("  v%-3d %s  round %s  %s" % (r["model_version"], r["h"], r["round_id"], r["created_at"].strftime("%H:%M:%S")))
        print("rounds:")
        for r in c.execute("SELECT r.round_id, r.state, r.reason, (SELECT count(*) FROM fl_updates u WHERE u.round_id = r.round_id) AS n, r.result "
                           "FROM fl_rounds r ORDER BY r.round_id").fetchall():
            res = r["result"] or {}
            print("  round %-3d %-7s updates %-3d %s" % (r["round_id"], r["state"], r["n"], r["reason"] or ("-> v%s %s" % (res.get("new_version"), res.get("privacy")))))
        print("privacy ledger:")
        for r in c.execute("SELECT round_id, mode, epsilon, cohort, cumulative_epsilon FROM fl_privacy ORDER BY round_id").fetchall():
            print("  round %-3d %-7s epsilon %.3f cohort %d cumulative %.3f" % (r["round_id"], r["mode"], r["epsilon"], r["cohort"], r["cumulative_epsilon"]))
        print("refusals and identity events (latest 8):")
        for r in c.execute("SELECT event, client_id, detail->>'reason' AS why FROM fl_events WHERE event IN ('update_refused','identity_mismatch') "
                           "ORDER BY event_id DESC LIMIT 8").fetchall():
            print("  %-18s %-12s %s" % (r["event"], r["client_id"], r["why"] or ""))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="fl.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("path")
    m = sub.add_parser("make-reference")
    m.add_argument("--out", required=True); m.add_argument("--key", required=True); m.add_argument("--tenant", required=True)
    m.add_argument("--version", default="bootstrap-1"); m.add_argument("--boot", type=int, required=True)
    m.add_argument("--since", type=int, required=True); m.add_argument("--until", type=int); m.add_argument("--exclude-labels")
    e = sub.add_parser("enroll"); e.add_argument("client_id"); e.add_argument("tenant"); e.add_argument("pubfile")
    sub.add_parser("revoke").add_argument("client_id")
    sub.add_parser("status")
    v = sub.add_parser("evaluate")
    v.add_argument("--tenant", required=True); v.add_argument("--labels", required=True); v.add_argument("--boot", type=int, required=True)
    v.add_argument("--since", type=int, required=True); v.add_argument("--test-from", type=int, required=True)
    a = ap.parse_args(argv)
    {"keygen": lambda: keygen(a.path), "make-reference": lambda: make_reference(a), "enroll": lambda: enroll(a.client_id, a.tenant, a.pubfile),
     "revoke": lambda: revoke(a.client_id), "status": status, "evaluate": lambda: evaluate(a)}[a.cmd]()


if __name__ == "__main__":
    main()
