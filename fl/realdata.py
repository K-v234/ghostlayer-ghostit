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


def split_labelled(ids, X, flagged, phases, clients=5, ref_frac=0.1, test_frac=0.3):
    """Labelled run: benign windows in time order -> earliest ref_frac = trusted reference, then client blocks, latest test_frac of
    benign = held-out benign. ALL attack windows are test-only (never trained on). Returns ref, blocks, Xt, ft, phase names of test."""
    order = np.argsort(ids)
    X, flagged, phases = X[order], flagged[order], np.asarray(phases)[order]
    B = X[~flagged]
    cut = int(len(B) * (1 - test_frac))
    train, Bt = B[:cut], B[cut:]
    nref = max(20, int(len(train) * ref_frac))
    if len(train) < nref + clients * 10 or flagged.sum() == 0 or len(Bt) == 0:
        raise ValueError("not enough data: %d benign train, %d benign test, %d attack windows" % (len(train), len(Bt), int(flagged.sum())))
    Xt = np.vstack([Bt, X[flagged]])
    ft = np.concatenate([np.zeros(len(Bt), bool), np.ones(int(flagged.sum()), bool)])
    pt = np.concatenate([np.array([""] * len(Bt), dtype=object), phases[flagged]])
    return train[:nref], np.array_split(train[nref:], clients), Xt, ft, pt


def load_labels(path):
    """JSON written by redteam.sh: [{"name":..., "start":epoch_s, "end":epoch_s}, ...]"""
    import json
    with open(path) as f:
        rows = json.load(f)
    return [(str(r["name"]), int(r["start"]), int(r["end"])) for r in rows]


def label_windows(ids, ranges, window_s=2, margin=(1, 3)):
    """Window w covers [w*window_s, (w+1)*window_s). It belongs to an attack phase if it overlaps [start-m0, end+m1] (the
    margin absorbs agent -> pipeline delay). Returns (flagged bool array, phase name array, '' for benign)."""
    ph = np.array([""] * len(ids), dtype=object)
    for name, a, b in ranges:
        lo, hi = a - margin[0], b + margin[1]
        for i, w in enumerate(ids):
            if w * window_s < hi and (w + 1) * window_s > lo:
                ph[i] = name
    return ph != "", ph


def _test_phases(ids, phases, test_frac=0.25):
    order = np.argsort(ids)
    return np.asarray(phases)[order][int(len(ids) * (1 - test_frac)):]


def _auroc(spec, p, mean, std, Xt, ft):
    s = model.scores(spec, p, (Xt - mean) / std)
    return model.auroc(s[~ft], s[ft])


def _phase_auroc(spec, p, mean, std, Xt, ft, pt, name):
    s = model.scores(spec, p, (Xt - mean) / std)
    return model.auroc(s[~ft], s[pt == name])


def run(load, clients=5, rounds=8, h=8, epochs=3, lr=0.05, seed=0, log=print):
    dsn = os.environ["GHOST_PG_DSN"]
    import psycopg
    if not psycopg.conninfo.conninfo_to_dict(dsn).get("dbname", "").endswith("_test"):
        raise SystemExit("refusing to run: this wipes the database, and its name must end in _test")
    import ghostit_db as G
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE"); c.execute("CREATE SCHEMA public")
    G.migrate(dsn)
    got = load()
    ids, X, flagged = got[:3]
    phases = got[3] if len(got) > 3 else None
    if phases is not None:
        ref_X, blocks, Xt, ft, pt = split_labelled(ids, X, flagged, phases, clients)
    else:
        ref_X, blocks, Xt, ft = split(ids, X, flagged, clients)
        pt = None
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
    by_phase = lambda p: {n: _phase_auroc(spec, p, mean, std, Xt, ft, pt, n) for n in sorted(set(pt[ft]))} if pt is not None else {}
    out = {"untrained": _auroc(spec, np.asarray(m0["params"]), mean, std, Xt, ft)}
    p = np.asarray(m0["params"], dtype=np.float64)
    for r in range(rounds):                                   # reference-only baseline: same epochs, trusted data only
        p = model.train(spec, p, (ref_X - mean) / std, epochs=epochs, lr=lr, seed=r)
    out["reference_only"] = _auroc(spec, p, mean, std, Xt, ft)
    out["phases_reference_only"] = by_phase(p)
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
    out["phases_federated"] = by_phase(np.asarray(m["params"], dtype=np.float64))
    out["federated"], out["curve"], out["dim"] = curve[-1], curve, len(p)
    out["central_dp_needs"] = dp.plan_central(len(cl), len(p), 1e-5)
    return out


def main():
    ch = features.ClickHouse()
    boot = os.environ.get("FL_BOOT_EPOCH")
    boot = int(boot) if boot else None
    since = int(os.environ["FL_SINCE"]) if os.environ.get("FL_SINCE") else None
    tenant = os.environ.get("FL_TENANT", "customer-test-001")
    labels = os.environ.get("FL_LABELS")
    if labels:                                           # labelled red-team run: attack windows come from the phase time ranges
        def load():
            ranges = load_labels(labels)
            lo = since if since is not None else min(a for _, a, _ in ranges) - int(os.environ.get("FL_BASELINE_S", "600"))
            print("data since epoch %d (baseline %d s before the first attack phase)" % (lo, min(a for _, a, _ in ranges) - lo))
            ids, X, _ = features.windows(ch, tenant, boot_epoch=boot, since=lo)
            fl, ph = label_windows(ids, ranges)
            print("labelled attack windows: %d (%s)" % (fl.sum(), ", ".join("%s=%d" % (n, (ph == n).sum()) for n in sorted(set(ph[fl])))))
            return ids, X, fl, ph
    else:
        load = lambda: features.windows(ch, tenant)
    res = run(load)
    print("\n== result (held-out AUROC, flagged vs unflagged windows) ==")
    for k in ("untrained", "reference_only", "federated"):
        print("%-15s %.3f" % (k, res[k]))
    for k in ("phases_reference_only", "phases_federated"):
        if res.get(k):
            print("%-22s %s" % (k, "  ".join("%s %.3f" % kv for kv in res[k].items())))
    eps = res["central_dp_needs"]
    print("central DP with %s simulated customers (dim %d): %s" % (os.environ.get("FL_CLIENTS", 5), res["dim"],
          "epsilon %.2f feasible" % eps if eps else "cohort too small, round would be refused (need more customers)"))
    print("scope: flagged windows are Ghost IT's own rule hits; this checks plumbing + rough signal, not detection quality.")


if __name__ == "__main__":
    main()
