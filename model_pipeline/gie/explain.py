"""GIE: why does a model alarm on normal work, and does requiring persistence fix it? Offline, on a dataset directory; changes nothing live.
  python3 -m model_pipeline.gie.explain --dataset DIR [--holdout-families c2] [--seed 7]
Prints (1) every benign window in val+test that scores above the threshold, with its biggest feature and the value, so a false alarm can be
explained and fixed at its cause, and (2) a table of 'k of the last n windows of a run must be anomalous' rules: window false alarms, benign RUNS
with at least one alert (the number an analyst feels), malicious runs detected and the delay to the first alert. The threshold always comes from
benign validation windows only; the table reports TEST (families seen in training) and HOLDOUT separately."""
import argparse
import os
import sys

import numpy as np

from model_pipeline.gie import bench as B, dataset as D, splits as S

WINDOW_S = B.WINDOW_S


def run_key(r):
    return r.scenario_id


def persistent_flags(rows, raw, k, n):
    """Window i of a run is flagged when at least k of its last n windows (in time order, inside the same run) were anomalous. raw: bool per row."""
    out = np.zeros(len(rows), dtype=bool)
    by_run = {}
    for i, r in enumerate(rows):
        by_run.setdefault(run_key(r), []).append(i)
    for idx in by_run.values():
        idx.sort(key=lambda i: rows[i].record.ts)
        hist = []
        for i in idx:
            hist.append(bool(raw[i]))
            hist = hist[-n:]
            out[i] = sum(hist) >= k
    return out


def persistent_scores(rows, scores, k, n):
    """Score of window i = the k-th largest of the last n scores in the same run (fewer than k windows seen so far -> 0). 'score > T' is then exactly 'at least k of the last n windows scored above T',
    so a threshold tuned on THESE scores is tuned on the rule that is used for alerting: one odd benign window cannot set it."""
    out = np.zeros(len(rows))
    by_run = {}
    for i, r in enumerate(rows):
        by_run.setdefault(run_key(r), []).append(i)
    for idx in by_run.values():
        idx.sort(key=lambda i: rows[i].record.ts)
        hist = []
        for i in idx:
            hist.append(float(scores[i]))
            hist = hist[-n:]
            out[i] = sorted(hist, reverse=True)[k - 1] if len(hist) >= k else 0.0
    return out


def run_level(rows, flagged):
    """-> (benign runs with any alert, benign runs, malicious runs detected, malicious runs, median seconds to first alert in detected malicious runs)."""
    runs = {}
    for i, r in enumerate(rows):
        runs.setdefault(run_key(r), []).append(i)
    fb = nb = dm = nm = 0
    delays = []
    for idx in runs.values():
        idx.sort(key=lambda i: rows[i].record.ts)
        lab = rows[idx[0]].label
        hit = [i for i in idx if flagged[i]]
        if lab == "benign":
            nb += 1
            fb += 1 if hit else 0
        elif lab == "malicious":
            nm += 1
            if hit:
                dm += 1
                delays.append(rows[hit[0]].record.ts - rows[idx[0]].record.ts)
    return fb, nb, dm, nm, (round(float(np.median(delays)), 1) if delays else None)


def schema_names(rows):
    return D.FR.SCHEMAS[rows[0].record.feature_schema_id][0]


def top_feature(model, X, M, names=None):
    """Name and ratio of the feature that drives each window's score (feature_calibrated_z only)."""
    z = np.abs((X - model.med) / model.scale) / model.ref * (M & model.usable)
    j = z.argmax(axis=1)
    names = names or D.FR.NAMES_V2
    return [(names[jj], float(z[i, jj])) for i, jj in enumerate(j)]


def explain(dataset_dir, holdout=(), seed=7, quantiles=(0.99, 0.95), rules=((1, 1), (2, 2), (2, 3), (3, 4))):
    rows, _ = D.load_rows(os.path.join(dataset_dir, "rows.jsonl"))
    split = S.split_rows(rows, seed, holdout)
    btrain = [r for r in split["train"] if r.label == "benign"]
    bval = [r for r in split["val"] if r.label == "benign"]
    if len(btrain) < 20 or len(bval) < 20:
        raise SystemExit("BLOCKED: not enough benign windows in train/val (%d/%d)" % (len(btrain), len(bval)))
    model = B.FeatureCalibratedZ().fit(*B.matrices(btrain)[:2])
    Xv, Mv, _ = B.matrices(bval)
    sv = model.score(Xv, Mv)
    out = []
    thr99 = float(np.quantile(sv, 0.99))
    out.append("threshold (99th pct of benign validation scores) = %.3f; benign train %d, val %d windows" % (thr99, len(btrain), len(bval)))
    out.append("")
    out.append("Benign windows above that threshold (val + test): workload | run | score | biggest feature (ratio) | its value")
    names = schema_names(rows)
    for sp in ("val", "test"):
        sub = [r for r in split[sp] if r.label == "benign"]
        if not sub:
            continue
        X, M, _ = B.matrices(sub)
        s = model.score(X, M)
        tf = top_feature(model, X, M, names)
        for i in np.where(s > thr99)[0]:
            r = sub[i]
            j = names.index(tf[i][0])
            out.append("  [%s] %s | %s | %.1f | %s (x%.1f) | %.4g" % (sp, r.family, r.scenario_id.split("#")[-1], s[i], tf[i][0], tf[i][1], r.record.values[j]))
    out.append("")
    out.append("Persistence rules (threshold from benign validation only). Columns: window false alarms | benign runs with an alert | malicious runs detected | median delay s")
    for part in ("test", "holdout"):
        sub = [r for r in split[part] if r.label in ("benign", "malicious")]
        if not sub:
            continue
        X, M, y = B.matrices(sub)
        s = model.score(X, M)
        out.append("%s: %d windows, %d runs" % (part.upper(), len(sub), len({run_key(r) for r in sub})))
        for q in quantiles:
            thr = float(np.quantile(sv, q))
            for k, n in rules:
                fl = persistent_flags(sub, s > thr, k, n)
                fb, nb, dm, nm, dly = run_level(sub, fl)
                out.append("  quantile %.2f, %d of last %d: window FP %d/%d | benign runs alerted %d/%d | malicious runs detected %d/%d | delay %s"
                           % (q, k, n, int((fl & (y == 0)).sum()), int((y == 0).sum()), fb, nb, dm, nm, dly))
        out.append("  -- threshold tuned on the same k-of-n rule (benign validation only; a single odd window cannot set it):")
        for q in quantiles:
            for k, n in rules:
                thr = float(np.quantile(persistent_scores(bval, sv, k, n), q))
                fl = persistent_scores(sub, s, k, n) > thr
                fb, nb, dm, nm, dly = run_level(sub, fl)
                out.append("  quantile %.2f, %d of last %d, threshold %.3f: window FP %d/%d | benign runs alerted %d/%d | malicious runs detected %d/%d | delay %s"
                           % (q, k, n, thr, int((fl & (y == 0)).sum()), int((y == 0).sum()), fb, nb, dm, nm, dly))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--holdout-families", default="")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv)
    print(explain(a.dataset, tuple(f for f in a.holdout_families.split(",") if f), a.seed))


if __name__ == "__main__":
    main()
