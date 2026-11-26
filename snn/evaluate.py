"""Shadow evaluation of the SNN against conventional baselines on held-out and adversarial workloads (Blueprint section 15, neuromorphic).
  python -m snn.evaluate --features features.tsv --runs runs.jsonl --train-end EPOCH --out report.json
features.tsv: long format 'bucket<TAB>name<TAB>value' (10 s buckets of one machine; names are event types plus _uniq_comm and _uniq_pid).
The decision rule is fixed BEFORE looking at results (see decide)."""
import argparse
import json
import resource
import sys
import time
from collections import defaultdict

import numpy as np

from .baselines import EwmaMahalanobis, Mahalanobis, Rate
from .model import SNNModel

BUCKET = 10
MAX_GAP = 6          # buckets; a longer gap in time resets temporal state


def auroc(pos, neg):
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    if len(pos) == 0 or len(neg) == 0:
        return None
    allv = np.concatenate([pos, neg]); order = allv.argsort(kind="mergesort"); ranks = np.empty(len(allv)); i = 0
    sv = allv[order]
    while i < len(sv):
        j = i
        while j + 1 < len(sv) and sv[j + 1] == sv[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1; i = j + 1
    return float((ranks[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * len(neg)))


def load_long(path):
    d = defaultdict(dict)
    for line in open(path):
        b, name, v = line.rstrip("\n").split("\t")
        d[int(b)][name] = float(v)
    return d


def build_matrix(d, train_buckets, k=20):
    totals = defaultdict(float)
    for b in train_buckets:
        for n, v in d[b].items():
            if not n.startswith("_"):
                totals[n] += v
    types = [n for n, _ in sorted(totals.items(), key=lambda kv: -kv[1])[:k]]
    buckets = sorted(d)
    X = np.zeros((len(buckets), len(types) + 3))
    for i, b in enumerate(buckets):
        row = d[b]
        X[i, :len(types)] = [row.get(t, 0.0) for t in types]
        X[i, len(types)] = sum(v for n, v in row.items() if not n.startswith("_") and n not in types)
        X[i, len(types) + 1], X[i, len(types) + 2] = row.get("_uniq_comm", 0.0), row.get("_uniq_pid", 0.0)
    return buckets, X, types + ["other", "_uniq_comm", "_uniq_pid"]


def breaks_of(buckets, idx=None):
    b = np.asarray(buckets if idx is None else [buckets[i] for i in idx])
    return [i for i in range(1, len(b)) if b[i] - b[i - 1] > MAX_GAP]


def decide(res, margin=0.03):
    """Promote only if the SNN beats the best baseline by >= margin AUROC on BOTH comparisons and its false-positive rate on the benign
    controls is no worse than that of the best-AUROC baseline. Anything else is a documented 'do not promote'."""
    snn = res["methods"]["snn"]; base = {k: v for k, v in res["methods"].items() if k != "snn"}
    reasons = []
    for key in ("auroc_vs_benign_controls", "auroc_vs_ordinary"):
        best = max(base.items(), key=lambda kv: (kv[1][key] or 0))
        if (snn[key] or 0) < (best[1][key] or 0) + margin:
            reasons.append("%s: SNN %.3f vs best baseline %s %.3f (needs +%.2f)" % (key, snn[key] or 0, best[0], best[1][key] or 0, margin))
    top = max(base.items(), key=lambda kv: np.mean([kv[1]["auroc_vs_benign_controls"] or 0, kv[1]["auroc_vs_ordinary"] or 0]))
    if snn["fpr_benign_controls"] > top[1]["fpr_benign_controls"]:
        reasons.append("false positives on benign controls: SNN %.3f > %s %.3f" % (snn["fpr_benign_controls"], top[0], top[1]["fpr_benign_controls"]))
    return {"promote": not reasons, "reasons": reasons or ["SNN beats every baseline by the required margin with no worse false-positive rate"]}


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--features", required=True); ap.add_argument("--runs", required=True)
    ap.add_argument("--train-end", type=int, required=True); ap.add_argument("--out", required=True); ap.add_argument("--save-model", default="")
    a = ap.parse_args(argv)
    d = load_long(a.features); tb = [b for b in d if b * BUCKET < a.train_end]
    if len(tb) < 500:
        sys.exit("too little training data: %d buckets" % len(tb))
    buckets, X, names = build_matrix(d, tb); ts = np.array(buckets) * BUCKET
    n_types = len(names) - 2
    tr = np.where(ts < a.train_end)[0]; cut = int(len(tr) * 0.8); fit_i, cal_i = tr[:cut], tr[cut:]
    ho = np.where(ts >= a.train_end)[0]
    runs = [json.loads(l) for l in open(a.runs) if l.strip()]
    lab = {}                       # index -> (kind, run name)
    for r in runs:
        for i in ho:
            if ts[i] >= r["start"] and ts[i] + BUCKET <= r["end"]:
                lab[int(i)] = (r["kind"], r["name"])
    near = np.zeros(len(ts), bool)
    for r in runs:
        near |= (ts + BUCKET > r["start"] - 90) & (ts < r["end"] + 90)
    ordinary = [int(i) for i in ho if not near[i]]
    adv = [i for i, (k, _) in lab.items() if k == "adversarial"]; ben = [i for i, (k, _) in lab.items() if k == "benign"]
    models = {"snn": SNNModel(X.shape[1], n=256, k=16, seed=7), "rate_zscore": Rate(), "mahalanobis": Mahalanobis(), "ewma_mahalanobis": EwmaMahalanobis()}
    res = {"features": names, "train_buckets": int(len(tr)), "fit_buckets": int(len(fit_i)), "calibration_buckets": int(len(cal_i)),
           "heldout_buckets": int(len(ho)), "adversarial_buckets": len(adv), "benign_control_buckets": len(ben), "ordinary_buckets": len(ordinary), "methods": {}}
    for name, m in models.items():
        m.fit(X[fit_i], breaks_of(buckets, fit_i), n_types=n_types) if name != "snn" else m.fit(X[fit_i], breaks_of(buckets, fit_i))
        cal = m.score(X[cal_i], breaks_of(buckets, cal_i)); thr = float(np.percentile(cal, 99.5))
        t0 = time.perf_counter(); sc = m.score(X[ho], breaks_of(buckets, ho)); dt = (time.perf_counter() - t0) * 1000 / max(len(ho), 1)
        s = {int(i): float(v) for i, v in zip(ho, sc)}
        per = {}
        for r in runs:
            idx = [i for i, (k, n) in lab.items() if n == r["name"]]
            if not idx:
                continue
            flagged = sorted(i for i in idx if s[i] > thr)
            per[r["name"]] = {"kind": r["kind"], "buckets": len(idx), "flagged": len(flagged), "mean_score": float(np.mean([s[i] for i in idx])),
                              "seconds_to_detect": (int(ts[flagged[0]] + BUCKET - r["start"]) if flagged else None)}
        res["methods"][name] = {"threshold": thr, "ms_per_bucket": dt,
            "auroc_vs_benign_controls": auroc([s[i] for i in adv], [s[i] for i in ben]), "auroc_vs_ordinary": auroc([s[i] for i in adv], [s[i] for i in ordinary]),
            "fpr_benign_controls": float(np.mean([s[i] > thr for i in ben])) if ben else None, "fpr_ordinary": float(np.mean([s[i] > thr for i in ordinary])) if ordinary else None,
            "adversarial_runs_detected": sum(1 for v in per.values() if v["kind"] == "adversarial" and v["flagged"]), "per_run": per}
        if name == "snn":
            res["methods"][name]["firing_rate"] = m.firing_rate(X[ho], breaks_of(buckets, ho))
            if a.save_model:
                res["model_artifact"] = m.save(a.save_model, {"features": names, "train_end": a.train_end})
    res["peak_rss_mb"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    res["decision"] = decide(res)
    json.dump(res, open(a.out, "w"), indent=1)
    print("buckets: train %d (fit %d / calibration %d), held-out %d; adversarial %d, benign controls %d, ordinary %d" %
          (len(tr), len(fit_i), len(cal_i), len(ho), len(adv), len(ben), len(ordinary)))
    f = lambda v: "  n/a" if v is None else "%.3f" % v
    print("%-18s %8s %8s %8s %8s %6s %9s" % ("method", "AUROC/bc", "AUROC/or", "FPR/bc", "FPR/or", "runs", "ms/bucket"))
    for n, m in res["methods"].items():
        print("%-18s %8s %8s %8s %8s %3d/%-2d %9.2f" % (n, f(m["auroc_vs_benign_controls"]), f(m["auroc_vs_ordinary"]), f(m["fpr_benign_controls"]), f(m["fpr_ordinary"]),
              m["adversarial_runs_detected"], sum(1 for r in runs if r["kind"] == "adversarial"), m["ms_per_bucket"]))
    print("peak RSS %.0f MB; SNN firing rate %.3f" % (res["peak_rss_mb"], res["methods"]["snn"]["firing_rate"]))
    print("detection delay (seconds) per adversarial run:")
    for r in (r for r in runs if r["kind"] == "adversarial"):
        print("  %-14s" % r["name"] + "  ".join("%s=%s" % (n[:6], res["methods"][n]["per_run"].get(r["name"], {}).get("seconds_to_detect")) for n in res["methods"]))
    print("DECISION: %s -- %s" % ("PROMOTE" if res["decision"]["promote"] else "DO NOT PROMOTE", "; ".join(res["decision"]["reasons"])))


if __name__ == "__main__":
    main()
