"""Score a shadow CANDIDATE file on a GIE dataset's windows and say what it would have flagged. Read-only: changes no model, no threshold, no live file.
  python3 -m model_pipeline.gie.shadow_eval --candidate FILE --dataset DIR [--dataset DIR2] [--json OUT]
Reports (1) the false-alarm rate on benign windows the candidate was NOT fitted on (held-out split windows, and the validation blocks of a quiet baseline),
(2) per attack scenario how many windows it flagged. Attack windows are never used for fitting, so they are fair to score. A window with no usable
observed feature is 'unavailable', counted apart, never scored 0. Lab data written by us: this is a measurement, not a validation claim."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

import numpy as np

from . import bench as B
from . import dataset as D
from . import splits as S


def score_rows(cand, rows):
    """-> array of scores (nan where no usable observed feature). Same formula as FeatureCalibratedZ.score and the shadow tap."""
    X, M, _ = B.matrices(rows)
    med, scale, ref = (np.asarray(cand[k], dtype=float) for k in ("med", "scale", "ref"))
    usable = np.asarray(cand["usable"], dtype=bool)
    ok = M & usable
    z = np.abs((X - med) / scale) / ref
    z = np.where(ok, z, -1.0)
    s = z.max(axis=1)
    return np.where(ok.any(axis=1), s, np.nan)


def heldout_benign(rows, seed=7):
    split = S.split_rows(rows, seed, ())
    held = [r for k in ("val", "test") for r in split[k] if r.label == "benign" and r.trusted and r.family != "baseline"]
    base = [r for r in rows if r.family == "baseline" and r.label == "benign" and r.trusted]
    held += [r for i, r in enumerate(base) if (i // 10) % 5 == 4]
    return held


def evaluate(cand, rows, seed=7):
    thr = float(cand["threshold"])
    held = heldout_benign(rows, seed)
    out = {"model_id": cand.get("model_id"), "threshold": thr, "benign_heldout": None, "attacks": {}}
    if held:
        s = score_rows(cand, held)
        ok = ~np.isnan(s)
        out["benign_heldout"] = {"windows": len(held), "unavailable": int((~ok).sum()), "flagged": int((s[ok] >= thr).sum()),
                                 "false_alarm_rate": float((s[ok] >= thr).mean()) if ok.any() else None}
    mal = [r for r in rows if r.label == "malicious"]
    by = defaultdict(list)
    for r in mal:
        by[getattr(r, "scenario_id", "?")].append(r)
    for sid, rs in sorted(by.items()):
        s = score_rows(cand, rs)
        ok = ~np.isnan(s)
        out["attacks"][sid] = {"windows": len(rs), "unavailable": int((~ok).sum()), "flagged": int((s[ok] >= thr).sum()),
                               "median_score": float(np.median(s[ok])) if ok.any() else None, "max_score": float(np.max(s[ok])) if ok.any() else None}
    tot_w = sum(v["windows"] - v["unavailable"] for v in out["attacks"].values())
    tot_f = sum(v["flagged"] for v in out["attacks"].values())
    out["attack_window_recall"] = (tot_f / tot_w) if tot_w else None
    out["attack_scenarios_with_any_flag"] = sum(1 for v in out["attacks"].values() if v["flagged"])
    return out


def main(argv=None):
    p = argparse.ArgumentParser(prog="shadow_eval")
    p.add_argument("--candidate", required=True)
    p.add_argument("--dataset", required=True, action="append")
    p.add_argument("--json", default="")
    a = p.parse_args(argv)
    cand = json.load(open(a.candidate, encoding="utf-8"))
    if cand.get("kind") != "ghost.shadow_candidate.v1":
        raise SystemExit("BLOCKED: not a shadow candidate file")
    rows = []
    for d in a.dataset:
        D.verify_dataset(d)
        r_, _ = D.load_rows(os.path.join(d, "rows.jsonl"))
        rows += r_
    r = evaluate(cand, rows)
    b = r["benign_heldout"]
    print("candidate %s  threshold %.4f" % (r["model_id"], r["threshold"]))
    if b:
        print("held-out benign: %d windows, %d unavailable, %d flagged, false-alarm rate %s" % (b["windows"], b["unavailable"], b["flagged"], b["false_alarm_rate"]))
    print("attack windows flagged / scored: recall %s; scenarios with any flag: %d of %d" % (r["attack_window_recall"], r["attack_scenarios_with_any_flag"], len(r["attacks"])))
    for sid, v in r["attacks"].items():
        print("  %-28s %3d windows  flagged %3d  unavailable %2d  median %s  max %s" % (sid, v["windows"], v["flagged"], v["unavailable"],
              None if v["median_score"] is None else round(v["median_score"], 3), None if v["max_score"] is None else round(v["max_score"], 3)))
    if a.json:
        json.dump(r, open(a.json, "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
