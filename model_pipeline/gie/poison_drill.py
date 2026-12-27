"""Poisoning drill (offline, SYNTHETIC data, MECHANICS ONLY - it proves the harness and shows how each candidate behaves, never real-world resistance).
Question: if an attacker gets some of their own activity labelled benign (or simply present in the "benign" training windows), how much attack detection is lost?
For each candidate in bench.py it trains on clean benign windows plus a fraction p of ATTACK-like windows, with the threshold chosen exactly as bench.py does
(the (1 - target_fpr) quantile of a clean benign validation set), then reports recall on fresh attack windows and the false-alarm rate on fresh benign ones.
It changes no live scoring, trains no production model and uses no customer data.
  python3 -m model_pipeline.gie.poison_drill [--seed 7] [--n 2000] [--fractions 0,0.01,0.05,0.1,0.2] [--json]"""
import argparse
import json
import sys

import numpy as np

from . import bench as B

D = 16
ATTACK_COLS = [2, 5, 9]


def synth(rng, n, attack=False):
    """Benign: modest independent positive features. Attack: a handful of features shifted up (a slow beacon, a burst of writes) on top of the same noise."""
    X = np.abs(rng.normal(1.0, 0.5, size=(n, D)))
    if attack:
        X[:, ATTACK_COLS] += rng.uniform(0.8, 1.6, size=(n, len(ATTACK_COLS)))   # same quiet pattern every time: the attacker repeats what they do
    return X, np.ones((n, D), dtype=bool)


def run(seed=7, n=2000, fractions=(0.0, 0.01, 0.05, 0.1, 0.2), target_fpr=0.01):
    rng = np.random.default_rng(seed)
    Xv, Mv = synth(rng, n)
    Xa, Ma = synth(rng, n, attack=True)                 # fresh attacks for scoring
    Xb, Mb = synth(rng, n)                              # fresh benign for scoring
    out = {"data": "synthetic", "claims_allowed": False, "note": "MECHANICS ONLY", "seed": seed, "n": n, "target_fpr": target_fpr, "results": []}
    for name, mk in (("robust_zscore", B.RobustZ), ("feature_calibrated_z", B.FeatureCalibratedZ), ("isolation_forest", lambda: B.IForest(seed))):
        for p in fractions:
            k = int(round(p * n))
            Xt, Mt = synth(rng, n)
            if k:
                Xp, Mp = synth(rng, k, attack=True)     # poison: attacker windows inside the "benign" training set
                Xt, Mt = np.vstack([Xt[:n - k], Xp]), np.vstack([Mt[:n - k], Mp])
            m = mk().fit(Xt, Mt)
            thr = float(np.quantile(m.score(Xv, Mv), 1 - target_fpr))
            rec = float((m.score(Xa, Ma) > thr).mean())
            fpr = float((m.score(Xb, Mb) > thr).mean())
            out["results"].append({"model": name, "poison_fraction": p, "recall": round(rec, 3), "false_alarm_rate": round(fpr, 4)})
    base = {r["model"]: r["recall"] for r in out["results"] if r["poison_fraction"] == 0.0}
    for r in out["results"]:
        r["recall_lost"] = round(base.get(r["model"], 0) - r["recall"], 3)
    return out


def text(rep):
    L = ["Poisoning drill (%s, %s)" % (rep["data"], rep["note"]), "model                  poison  recall  lost   false-alarm"]
    for r in rep["results"]:
        L.append("%-22s %5.2f  %6.3f  %5.3f  %6.4f" % (r["model"], r["poison_fraction"], r["recall"], r["recall_lost"], r["false_alarm_rate"]))
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--fractions", default="0,0.01,0.05,0.1,0.2")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    rep = run(a.seed, a.n, tuple(float(x) for x in a.fractions.split(",")))
    print(json.dumps(rep, indent=2) if a.json else text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
