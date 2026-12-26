"""GIE-04: benchmark harness. Anomaly-detection task: fit on BENIGN training windows only, choose the alert threshold on benign VALIDATION windows
with a fixed rule (the (1 - target_fpr) quantile), report on TEST and the final HOLDOUT. Candidates are compared with simple baselines on the same split.

Reports (JSON + Markdown) carry: dataset manifest hash, schema id, split seed, commit, dependency versions, model hash, metrics with sample counts and
Wilson intervals, per-family / per-platform / per-workload results, false positives per endpoint-day, detection latency, inference latency percentiles,
CPU and RAM. Labels that are not trusted (synthetic, weak, rule-derived) make the report say MECHANICS ONLY and set claims_allowed false.

  python3 -m model_pipeline.gie.bench run --dataset DIR --out OUT_DIR [--seed 7] [--holdout-families c2,impact] [--target-fpr 0.01]
No network is used."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pickle
import platform as _platform
import resource
import subprocess
import sys
import time

import numpy as np

from . import dataset as D
from . import splits as S

WINDOW_S = 15.0


# ------------------------------------------------------------------ candidates (all fit on benign train only)
class RobustZ:
    """Simple statistical baseline: median / MAD per observed column; score = largest |z| over the columns that are observed in this window."""
    name = "robust_zscore"

    def fit(self, X, M):
        self.med = np.array([np.median(X[M[:, j], j]) if M[:, j].any() else 0.0 for j in range(X.shape[1])])
        mad = np.array([np.median(np.abs(X[M[:, j], j] - self.med[j])) if M[:, j].any() else 1.0 for j in range(X.shape[1])])
        self.scale = np.where(mad < 1e-9, np.maximum(1.4826 * np.std(X, axis=0), 1e-3), 1.4826 * mad)
        self.usable = M.mean(axis=0) >= 0.5
        return self

    def score(self, X, M):
        z = np.abs((X - self.med) / self.scale) * (M & self.usable)
        return z.max(axis=1)

    def blob(self):
        return pickle.dumps((self.med.tolist(), self.scale.tolist(), self.usable.tolist()))


class FeatureCalibratedZ(RobustZ):
    """Same median/MAD z-scores as RobustZ, but each feature's z is divided by how far BENIGN TRAINING windows reach on that feature
    (their 95th percentile of |z|, at least 1), and the score is the largest of those ratios. RobustZ lets the noisiest benign features
    (an admin script's process starts, a backup's writes) set one threshold for every feature, which hides a clear rise on a quiet feature
    (lab capture 2: a beacon's connection rate was 2-3x normal but below that threshold). Uses benign training windows only."""
    name = "feature_calibrated_z"

    def fit(self, X, M):
        super().fit(X, M)
        z = np.abs((X - self.med) / self.scale)
        self.ref = np.array([max(float(np.quantile(z[M[:, j], j], 0.95)) if M[:, j].any() else 1.0, 1.0) for j in range(X.shape[1])])
        return self

    def score(self, X, M):
        z = np.abs((X - self.med) / self.scale) / self.ref * (M & self.usable)
        return z.max(axis=1)

    def blob(self):
        return pickle.dumps((self.med.tolist(), self.scale.tolist(), self.usable.tolist(), self.ref.tolist()))


class IForest:
    name = "isolation_forest"

    def __init__(self, seed):
        self.seed = seed

    def fit(self, X, M):
        from sklearn.ensemble import IsolationForest
        self.usable = M.mean(axis=0) >= 0.5                       # a column that is mostly unobserved carries no information: dropped, not zero-filled
        self.m = IsolationForest(n_estimators=100, random_state=self.seed, n_jobs=1).fit(X[:, self.usable])
        return self

    def score(self, X, M):
        return -self.m.score_samples(X[:, self.usable])

    def blob(self):
        return pickle.dumps((self.usable.tolist(), [t.tree_.node_count for t in self.m.estimators_]))


class AlwaysBenign:
    name = "always_benign"

    def fit(self, X, M):
        return self

    def score(self, X, M):
        return np.zeros(len(X))

    def blob(self):
        return b"always_benign"


def matrices(rows):
    X = np.array([r.record.values for r in rows], dtype=np.float64).reshape(len(rows), -1)
    M = np.array([r.record.observed for r in rows], dtype=bool).reshape(len(rows), -1)
    y = np.array([1 if r.label == "malicious" else 0 for r in rows], dtype=int)
    return X, M, y


# ------------------------------------------------------------------ metrics
def wilson(k, n, z=1.96):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def pr_auc(y, s):
    if y.sum() == 0 or y.sum() == len(y):
        return None
    from sklearn.metrics import average_precision_score
    return round(float(average_precision_score(y, s)), 4)


def confusion(y, flagged):
    tp = int(((y == 1) & flagged).sum()); fp = int(((y == 0) & flagged).sum())
    fn = int(((y == 1) & ~flagged).sum()); tn = int(((y == 0) & ~flagged).sum())
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if (p is not None and r is not None) else None)
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=None if p is None else round(p, 4), recall=None if r is None else round(r, 4),
                recall_ci95=wilson(tp, tp + fn), f1=None if f1 is None else round(f1, 4), n_malicious=tp + fn, n_benign=fp + tn)


def evaluate(model, rows, thr):
    if not rows:
        return {"n": 0}
    X, M, y = matrices(rows)
    s = model.score(X, M)
    fl = s > thr
    res = confusion(y, fl)
    res["n"] = len(rows)
    res["pr_auc"] = pr_auc(y, s)
    ben = int((y == 0).sum())
    res["false_positives_per_endpoint_day"] = None if ben == 0 else round(res["fp"] / (ben * WINDOW_S / 86400.0), 2)
    res["alerts_total"] = int(fl.sum())
    fam = {}
    for f in sorted({r.family for r, yy in zip(rows, y) if yy == 1}):
        idx = [i for i, r in enumerate(rows) if r.family == f and y[i] == 1]
        fam[f] = {"n": len(idx), "missed": int((~fl[idx]).sum()), "recall": round(float(fl[idx].mean()), 4)}
    res["by_family_malicious"] = fam
    plat = {}
    for p in sorted({r.record.platform or "unknown" for r in rows}):
        idx = [i for i, r in enumerate(rows) if (r.record.platform or "unknown") == p]
        c = confusion(y[idx], fl[idx]); plat[p] = {k: c[k] for k in ("n_malicious", "n_benign", "precision", "recall", "fp")}
    res["by_platform"] = plat
    work = {}
    for f in sorted({r.family for r, yy in zip(rows, y) if yy == 0}):
        idx = [i for i, r in enumerate(rows) if r.family == f and y[i] == 0]
        work[f] = {"n": len(idx), "false_positives": int(fl[idx].sum())}
    res["by_benign_workload"] = work
    # detection latency: seconds from the first malicious window of a run to the first flagged window of that run
    lat, undetected = [], 0
    for run in sorted({r.scenario_id for r, yy in zip(rows, y) if yy == 1}):
        idx = sorted([i for i, r in enumerate(rows) if r.scenario_id == run and y[i] == 1], key=lambda i: rows[i].record.ts)
        hit = [i for i in idx if fl[i]]
        if hit:
            lat.append(rows[hit[0]].record.ts - rows[idx[0]].record.ts)
        else:
            undetected += 1
    res["detection_latency_s"] = {"runs_detected": len(lat), "runs_undetected": undetected,
                                  "median": None if not lat else round(float(np.median(lat)), 2), "max": None if not lat else round(float(max(lat)), 2)}
    return res


def latency_profile(model, rows, n=300):
    X, M, _ = matrices(rows[:n])
    ts = []
    for i in range(len(X)):
        t0 = time.perf_counter()
        model.score(X[i:i + 1], M[i:i + 1])
        ts.append((time.perf_counter() - t0) * 1000.0)
    a = np.array(ts)
    return {"windows": len(a), "p50_ms": round(float(np.percentile(a, 50)), 3), "p95_ms": round(float(np.percentile(a, 95)), 3), "p99_ms": round(float(np.percentile(a, 99)), 3)}


def env_info():
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=D.ROOT, timeout=10).stdout.strip() or "unknown"
    except Exception:
        commit = "unknown"
    import sklearn
    return {"commit": commit, "python": sys.version.split()[0], "numpy": np.__version__, "scikit_learn": sklearn.__version__, "platform": _platform.platform()}


# ------------------------------------------------------------------ run
def run(dataset_dir, out_dir, seed=7, holdout_families=(), target_fpr=0.01):
    manifest = D.verify_dataset(dataset_dir)
    rows, st = D.load_rows(os.path.join(dataset_dir, "rows.jsonl"))
    split = S.split_rows(rows, seed, holdout_families)
    S.assert_no_leakage(split, holdout_families)
    benign_train = [r for r in split["train"] if r.label == "benign"]
    benign_val = [r for r in split["val"] if r.label == "benign"]
    if len(benign_train) < 20 or len(benign_val) < 20:
        raise SystemExit("BLOCKED: not enough benign windows in train/val (%d/%d)" % (len(benign_train), len(benign_val)))
    Xt, Mt, _ = matrices(benign_train)
    Xv, Mv, _ = matrices(benign_val)
    all_trusted = all(r.trusted for r in rows if r.label in ("benign", "malicious"))
    cpu0 = time.process_time()
    results = {}
    for cand in (AlwaysBenign(), RobustZ(), FeatureCalibratedZ(), IForest(seed)):
        model = cand.fit(Xt, Mt)
        thr = float(np.quantile(model.score(Xv, Mv), 1.0 - target_fpr)) if cand.name != "always_benign" else float("inf")
        results[cand.name] = {"threshold": None if thr == float("inf") else round(thr, 6), "model_sha256": hashlib.sha256(model.blob()).hexdigest(),
                              "test": evaluate(model, [r for r in split["test"] if r.label in ("benign", "malicious")], thr),
                              "holdout": evaluate(model, [r for r in split["holdout"] if r.label in ("benign", "malicious")], thr),
                              "inference": latency_profile(model, split["test"] or rows)}
    resources = {"cpu_seconds_fit_and_eval": round(time.process_time() - cpu0, 3), "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)}
    report = {"report_version": 1, "dataset": {"id": manifest["dataset_id"], "version": manifest["version"], "manifest_sha256": manifest["manifest_sha256"],
                                               "source_kind": manifest["source_kind"], "feature_schema_id": manifest["feature_schema_id"], "load": st},
              "split": {"seed": seed, "holdout_families": list(holdout_families), "target_fpr": target_fpr,
                        "sizes": {k: len(v) for k, v in split.items()}, "units": {k: len({r.scenario_id for r in v}) for k, v in split.items()}},
              "environment": env_info(), "resources": resources, "candidates": results,
              "claims_allowed": bool(manifest["claims_allowed"] and all_trusted),
              "verdict": "MECHANICS ONLY: labels are not all trusted observed data; these numbers say nothing about detection quality." if not (manifest["claims_allowed"] and all_trusted)
                         else "Labels are trusted. Still read the per-family, holdout and false-positive numbers, not a single aggregate."}
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(to_markdown(report))
    return report


def to_markdown(r):
    L = ["# GIE benchmark report", "", "**%s**" % r["verdict"], "",
         "Dataset `%s` v%s (%s), schema `%s`, manifest `%s`." % (r["dataset"]["id"], r["dataset"]["version"], r["dataset"]["source_kind"], r["dataset"]["feature_schema_id"], r["dataset"]["manifest_sha256"][:16]),
         "Split seed %s, holdout families %s, target FPR %s, sizes %s. Commit `%s`, %s." % (r["split"]["seed"], r["split"]["holdout_families"] or "none", r["split"]["target_fpr"], r["split"]["sizes"], r["environment"]["commit"][:12], r["environment"]["python"]),
         "", "| candidate | split | n | precision | recall (95% CI) | F1 | PR-AUC | FP/endpoint-day | alerts |", "|---|---|---|---|---|---|---|---|---|"]
    for name, c in r["candidates"].items():
        for sp in ("test", "holdout"):
            t = c[sp]
            if not t.get("n"):
                continue
            L.append("| %s | %s | %d | %s | %s %s | %s | %s | %s | %d |" % (name, sp, t["n"], t["precision"], t["recall"], t["recall_ci95"], t["f1"], t["pr_auc"], t["false_positives_per_endpoint_day"], t["alerts_total"]))
    L += ["", "## Missed by family (test) and latency", ""]
    for name, c in r["candidates"].items():
        t = c["test"]
        L.append("- **%s**: missed %s; latency %s; inference p50/p95/p99 %s/%s/%s ms" % (name, {k: v["missed"] for k, v in t.get("by_family_malicious", {}).items()}, t.get("detection_latency_s"), c["inference"]["p50_ms"], c["inference"]["p95_ms"], c["inference"]["p99_ms"]))
    L += ["", "## Benign workloads: false positives (test)", ""]
    for name, c in r["candidates"].items():
        L.append("- **%s**: %s" % (name, {k: v["false_positives"] for k, v in c["test"].get("by_benign_workload", {}).items()}))
    L += ["", "Resources: %s. Reproduce: `python3 -m model_pipeline.gie.bench run --dataset <dir> --out <dir> --seed %s`." % (r["resources"], r["split"]["seed"]), ""]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dataset", required=True); r.add_argument("--out", required=True)
    r.add_argument("--seed", type=int, default=7); r.add_argument("--holdout-families", default=""); r.add_argument("--target-fpr", type=float, default=0.01)
    a = ap.parse_args(argv)
    rep = run(a.dataset, a.out, a.seed, tuple(x for x in a.holdout_families.split(",") if x), a.target_fpr)
    print(rep["verdict"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
