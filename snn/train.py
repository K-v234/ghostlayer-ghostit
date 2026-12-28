"""Fit the SNN on BENIGN time only and write the artefact the shadow scorer loads (label-free: no attack data, no verdicts).
  python3 -m snn.train --features features.tsv [--features more.tsv] [--runs runs.jsonl] [--weighted] --out DIR/model
features.tsv: the long format written by snn.extract (use `--weighted` there too if you pass it here, so training counts what the live scorer counts).
--runs: JSONL of labelled lab runs (start/end epoch); buckets within 90 s of any run are dropped, so attacks never enter the benign fit.
Threshold = 99.5th percentile of scores on the last 20% of the benign buckets (as in snn.evaluate). Writes DIR/model.json + DIR/model.npz.
Nothing here changes a live model: the file is only read by detection/behavioral/snn_shadow.py when the owner has installed it."""
import argparse
import hashlib
import json
import sys

import numpy as np

from .evaluate import BUCKET, breaks_of, build_matrix, load_long
from .model import SNNModel

MIN_BUCKETS = 500


def train(feature_files, runs=None, weighted=False, out=None, seed=7):
    d = {}
    hashes = []
    for f in feature_files:
        raw = open(f, "rb").read()
        hashes.append(hashlib.sha256(raw).hexdigest()[:16])
        for b, row in load_long(f).items():
            d.setdefault(b, {}).update(row)
    near = []
    for r in runs or []:
        near.append((r["start"] - 90, r["end"] + 90))
    keep = [b for b in d if not any(a <= b * BUCKET + BUCKET and b * BUCKET <= z for a, z in near)]
    if len(keep) < MIN_BUCKETS:
        raise SystemExit("too little benign data: %d buckets after removing attack runs (need %d)" % (len(keep), MIN_BUCKETS))
    dk = {b: d[b] for b in keep}
    buckets, X, names = build_matrix(dk, keep)
    cut = int(len(buckets) * 0.8)
    fit_i, cal_i = np.arange(cut), np.arange(cut, len(buckets))
    m = SNNModel(X.shape[1], n=256, k=16, seed=seed)
    m.fit(X[fit_i], breaks_of(buckets, fit_i))
    cal = m.score(X[cal_i], breaks_of(buckets, cal_i))
    thr = float(np.percentile(cal, 99.5))
    meta = {"features": names, "threshold": thr, "count_mode": "coalesced" if weighted else "rows", "benign_buckets": len(buckets),
            "fit_buckets": int(len(fit_i)), "calibration_buckets": int(len(cal_i)), "input_hashes": hashes, "kind": "snn_shadow_candidate",
            "limits": "fitted on benign time of the named machine only; label-free; not validated against attacks"}
    side = m.save(out, meta) if out else None
    return {"threshold": thr, "buckets": len(buckets), "features": names, "artifact": side}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", action="append", required=True)
    ap.add_argument("--runs", default="")
    ap.add_argument("--weighted", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    runs = [json.loads(l) for l in open(a.runs) if l.strip()] if a.runs else []
    res = train(a.features, runs, a.weighted, a.out)
    print("wrote %s.json / .npz  features=%d  benign_buckets=%d  threshold=%.4f  count_mode=%s" %
          (a.out, len(res["features"]), res["buckets"], res["threshold"], "coalesced" if a.weighted else "rows"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
