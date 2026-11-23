"""Slice 3b: federation on REAL telemetry. Windows come from ClickHouse (fl.features), are split in time, benign windows are
dealt to K simulated customers in contiguous blocks, and real signed rounds run through fl.server.Server on a throwaway
PostgreSQL database. Reports held-out AUROC (flagged vs unflagged windows) for: untrained, reference-only, federated.
Honest scope: flagged windows are Ghost IT's own rule hits, so this validates plumbing and gives a rough signal only.
  python -m fl.realdata   (env: GHOST_PG_DSN must name a database ending in _test; GHOST_CH_*; FL_TENANT)"""
import math
import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

from fl import dp, features, merkle, model            # noqa: E402
from fl.client import Client                          # noqa: E402
from fl.server import Server                          # noqa: E402


def split(ids, X, flagged, clients=5, ref_frac=0.1, test_frac=0.25):
    """Time-ordered split. Test = latest windows (benign + flagged). Train = earlier benign only: the earliest ref_frac become the
    trusted reference, the rest are dealt to `clients` in contiguous time blocks (each customer sees its own period)."""
    order = np.argsort(ids)
    X, flagged = X[order], flagged[order]
    cut = int(len(X) * (1 - test_frac))
    Xt, ft = X[cut:], flagged[cut:]
    train = X[:cut][~flagged[:cut]]
    nref = max(20, int(len(train) * ref_frac))
    if len(train) < nref + clients * 10 or ft.sum() == 0 or (~ft).sum() == 0:
        raise ValueError("not enough data: %d train windows, %d test (%d flagged)" % (len(train), len(Xt), int(ft.sum())))
    return train[:nref], np.array_split(train[nref:], clients), Xt, ft


def _auroc(spec, p, mean, std, Xt, ft):
    s = model.scores(spec, p, (Xt - mean) / std)
    return model.auroc(s[~ft], s[ft])


def run(load, clients=5, rounds=8, h=8, epochs=3, lr=0.05, seed=0, log=print):
    dsn = os.environ["GHOST_PG_DSN"]
    import psycopg
    if not psycopg.conninfo.conninfo_to_dict(dsn).get("dbname", "").endswith("_test"):
        raise SystemExit("refusing to run: this wipes the database, and its name must end in _test")
    import ghostit_db as G
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
    G.migrate(dsn)
    ids, X, flagged = load()
    ref_X, blocks, Xt, ft = split(ids, X, flagged, clients)
    log("windows: %d total, %d flagged | reference %d | clients %s | test %d (%d flagged)" % (
        len(X), int(flagged.sum()), len(ref_X), [len(b) for b in blocks], len(Xt), int(ft.sum())))
    spec = model.Spec(features.DIM, h)
    ref = merkle.ReferenceDataset(ref_X, [0] * len(ref_X), ["synthetic"] * len(ref_X), "real-bootstrap")
    rpriv, rpub = merkle.generate_keypair()
    mpriv, mpub = merkle.generate_keypair()
    srv = Server(spec, ref, ref.sign(rpriv), rpub, mpriv, rng=np.random.default_rng(seed))
    srv.init_model(seed)
    m0 = srv.latest_model()
    mean, std = np.asarray(m0["norm_mean"]), np.asarray(m0["norm_std"])
    out = {"untrained": _auroc(spec, np.asarray(m0["params"]), mean, std, Xt, ft)}
    p = np.asarray(m0["params"], dtype=np.float64)
    for r in range(rounds):                                   # reference-only baseline: same epochs, trusted data only
        p = model.train(spec, p, (ref_X - mean) / std, epochs=epochs, lr=lr, seed=r)
    out["reference_only"] = _auroc(spec, p, mean, std, Xt, ft)
    cl = []
    for i, b in enumerate(blocks):
        priv, pub = merkle.generate_keypair()
        srv.register_client("c%d" % i, "sim-%d" % i, pub)
        cl.append((Client("c%d" % i, priv, spec, mpub, dp.Budget(1e9), np.random.default_rng(seed + i)), b))
    curve = []
    for r in range(rounds):
        rid = srv.open_round(epochs=epochs, lr=lr, min_clients=len(cl), privacy="none")
        rs = srv.round_spec(rid)
        sp = dict(rs["spec"], base_sha256=rs["base_sha256"])
        m = srv.latest_model()
        pkg = {k: m[k] for k in ("statement", "signature", "params", "norm_mean", "norm_std")}
        for c, b in cl:
            srv.submit(*c.participate(b, rid, sp, pkg))
        srv.close_round(rid)
        m = srv.latest_model()
        curve.append(_auroc(spec, np.asarray(m["params"]), mean, std, Xt, ft))
        log("round %d  model v%d  held-out AUROC %.3f" % (r + 1, m["version"], curve[-1]))
    out["federated"], out["curve"], out["dim"] = curve[-1], curve, len(p)
    out["central_dp_needs"] = dp.plan_central(len(cl), len(p), 1e-5)
    return out


def main():
    ch = features.ClickHouse()
    tenant = os.environ.get("FL_TENANT", "customer-test-001")
    res = run(lambda: features.windows(ch, tenant))
    print("\n== result (held-out AUROC, flagged vs unflagged windows) ==")
    for k in ("untrained", "reference_only", "federated"):
        print("%-15s %.3f" % (k, res[k]))
    eps = res["central_dp_needs"]
    print("central DP with %s simulated customers (dim %d): %s" % (os.environ.get("FL_CLIENTS", 5), res["dim"],
          "epsilon %.2f feasible" % eps if eps else "cohort too small, round would be refused (need more customers)"))
    print("scope: flagged windows are Ghost IT's own rule hits; this checks plumbing + rough signal, not detection quality.")


if __name__ == "__main__":
    main()
