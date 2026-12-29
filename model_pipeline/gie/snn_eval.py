"""SNN on the common harness (directive layer 3, section 10): the spiking-reservoir model scored on the SAME 15 s windows, the SAME baseline fit/calibration split, the SAME
alert budgets and the SAME incident counting as host and flow in family_eval, so its numbers can be compared with theirs and not with its own offline AUROC.
  python3 -m model_pipeline.gie.snn_eval --host HOST --base-events E --base-capture C --eval-events E2 --eval-capture C2 [--platform windows] [--budgets 5,25]
Offline only: it trains nothing that is saved, writes no model file, changes no live scoring and uses no label to fit or calibrate (the threshold comes from benign
calibration windows exactly as for the other scorers). The reservoir state is reset where the windows are not consecutive (a gap > 2 windows), the live rule.
Honest limits printed with every report: one machine, windows built from the v5 feature vector (not raw type counts as the shadow scorer uses), seed fixed, no interval."""
import argparse
import sys

import numpy as np

from . import family_eval as F

SEED = 7


def _breaks(ws):
    return [i for i in range(1, len(ws)) if ws[i] - ws[i - 1] > 2 * F.WINDOW_S]


def fit_snn(fit_buckets, cal_buckets, seed=SEED):
    """-> (model, calibration scores). Imported lazily: the SNN package needs numpy only."""
    from snn.model import SNNModel
    X = np.array([b.host[0] for b in fit_buckets], dtype=float)
    ws = [b.ws for b in fit_buckets]
    m = SNNModel(X.shape[1], n=256, k=min(16, max(2, len(fit_buckets) // 4)), seed=seed).fit(X, _breaks(ws))
    Xc = np.array([b.host[0] for b in cal_buckets], dtype=float)
    return m, [float(s) for s in m.score(Xc, _breaks([b.ws for b in cal_buckets]))]


def score_items(model, items):
    """items: [(bucket, period)] in time order -> list of scores aligned to items."""
    X = np.array([b.host[0] for b, _ in items], dtype=float)
    return [float(s) for s in model.score(X, _breaks([b.ws for b, _ in items]))]


def compare(base_events, base_capture, eval_events, eval_capture, host, platform="linux", budgets=(5, 25), split="halves"):
    fit, cal = F.split_baseline(F.collect_baseline(base_events, base_capture, host, platform), split)
    st = F.fit_state(fit, cal)
    snn, snn_cal = fit_snn(fit, cal)
    items = F.collect_eval(eval_events, eval_capture, host, platform)
    snn_scores = score_items(snn, items)
    frozen = dict(st)
    frozen["novelty"], frozen["flow"] = st["novelty"].freeze_copy(), st["flow"].freeze_copy()
    scored = [F.score_bucket(frozen, b)[0] for b, _ in items]
    cal_scores = {"host": st["cal_scores"]["host"], "flow": st["cal_scores"]["flow"], "snn": snn_cal}
    per_s = {"host": [s["host"][0] for s in scored], "flow": [s["flow"][0] for s in scored], "snn": snn_scores}
    runs = sorted({(p["run_id"], p["scenario_id"]) for _, p in items if p["label"] == "malicious"})
    ben_idx = [i for i, (_, p) in enumerate(items) if p["label"] != "malicious"]
    ben_span = len(ben_idx) * F.WINDOW_S
    out = {"host": host, "platform": platform, "fit_windows": len(fit), "calibration_windows": len(cal), "attack_runs": len(runs), "benign_eval_windows": len(ben_idx),
           "calibration_span_s": st["cal_span_s"], "budgets": {}, "limits": ["one machine", "SNN reads the v5 feature vector, not raw type counts", "fixed seed, no interval", "false alarms per day are extrapolated from the benign eval windows"]}
    for N in budgets:
        row = {}
        for name in ("host", "flow", "snn"):
            thr, cal_rate = F.threshold_for_budget(cal_scores[name], st["cal_span_s"], N)
            if thr is None:
                row[name] = None
                continue
            sc = per_s[name]
            flagged = [(items[i][1]["run_id"], items[i][0].ws) for i in range(len(items)) if sc[i] == sc[i] and sc[i] > thr]
            det = {rid: sid for rid, sid in runs if any(r == rid for r, _ in flagged)}
            ben_flag = [(items[i][1]["run_id"], items[i][0].ws) for i in ben_idx if sc[i] == sc[i] and sc[i] > thr]
            per_day = (F.incidents(ben_flag) * F.DAY_S / ben_span) if ben_span else None
            row[name] = {"threshold": thr, "calibration_alerts_per_day": cal_rate, "runs_detected": len(det), "runs": len(runs),
                         "missed": sorted(sid for rid, sid in runs if rid not in det), "benign_incidents_per_day": per_day}
        out["budgets"][str(N)] = row
    return out


def text(res):
    L = ["SNN vs host vs flow on %s (%s): fit %d / calibration %d windows, %d attack runs, %d benign eval windows" %
         (res["host"], res["platform"], res["fit_windows"], res["calibration_windows"], res["attack_runs"], res["benign_eval_windows"])]
    for N, row in res["budgets"].items():
        L.append("budget %s alerts/day:" % N)
        for name, r in row.items():
            if r is None:
                L.append("  %-5s no threshold (not enough calibration data)" % name)
            else:
                L.append("  %-5s detected %d/%d  benign incidents/day %s  missed: %s" % (name, r["runs_detected"], r["runs"], "n/a" if r["benign_incidents_per_day"] is None else "%.0f" % r["benign_incidents_per_day"], ", ".join(r["missed"]) or "none"))
    L.append("limits: " + "; ".join(res["limits"]))
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--base-events", required=True)
    ap.add_argument("--base-capture", required=True)
    ap.add_argument("--eval-events", required=True)
    ap.add_argument("--eval-capture", required=True)
    ap.add_argument("--platform", default="linux")
    ap.add_argument("--budgets", default="5,25")
    ap.add_argument("--split", default="halves")
    a = ap.parse_args(argv)
    try:
        F.check_independent  # noqa: B018 (the independence guard lives in family_eval.main; the lab runner win_eval applies it before calling this)
        res = compare(a.base_events, a.base_capture, a.eval_events, a.eval_capture, a.host, a.platform, tuple(int(x) for x in a.budgets.split(",")), a.split)
    except Exception as e:
        print("snn_eval: %s" % e, file=sys.stderr)
        return 2
    print(text(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
