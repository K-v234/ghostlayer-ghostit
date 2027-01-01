"""M4.1d runner: offline measurement of the existing behavioural scorer on cached windows of ONE platform. Dev split only (the cache loader refuses anything else).
  python3 -m model_pipeline.gie.m41d.run_m41d --base-cache B.cache.jsonl --eval-cache E.cache.jsonl --model data/models/isolation_forest.onnx --json OUT.json --text OUT.txt
  python3 -m model_pipeline.gie.m41d.run_m41d --compare A.json B.json            (reproducibility of two independent runs)
Exit 3: a reconciliation check failed (recorder final scores differ from the existing E0b replay, or scorers were not evaluated on identical windows).

PRE-REGISTERED PROMOTION GATE (fixed before any run; owner decision 31 Dec 2026). A candidate (masked, max_z, top3) is ELIGIBLE FOR FURTHER CONSIDERATION on a platform only if ALL hold:
  G1  mean AUROC difference against the strongest valid baseline is at least +0.03;
  G2  the paired run-level bootstrap 95 % interval of that difference is above zero (the 98.3 % interval is also reported: three candidates are tested);
  G3  false-alert budget not worse: at the 20/day budget, runs detected >= the baseline's and dev-benign incidents/day <= the baseline's, both rows resolved (an unresolved row = not shown);
  G4  reproducible: two independent runs give identical digests (set by --compare);
  G5  no UNSCORABLE or missing-telemetry window is counted as benign (excluded from both classes, counted and reported; true by construction and checked).
Otherwise: FAIL when the point difference is <= 0, else INCONCLUSIVE. ELIGIBLE means worth a further study, never promotion or activation.
Strongest valid baseline = highest AUROC among live_entity, live_population, live_final (E0b), e1 Mahalanobis, robust covariance, EWMA-Mahalanobis, and the SNN control (mean of ten seeds),
all on the SAME windows, labels, run ids and split; the SNN counts only if that identity is verified, otherwise it is reported separately."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
import subprocess
import sys

from model_pipeline.gie import candidates as CAND
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie import snn_controls as SC

from . import absorption as AB
from . import aggregators as AG
from . import frozen as FZ
from . import analysis as AN
from . import recorder as RECD
from . import stats as S

CANDIDATES = AG.CANDIDATES
LIVE_SCORES = ("live_entity", "live_population", "live_final")
E1_NAMES = {"e1_mahalanobis_v5": "mahalanobis", "e1_robust_covariance_v5": "robust_covariance", "e1_ewma_mahalanobis_v5": "ewma_mahalanobis"}
BUDGETS = (20.0, 50.0, 100.0, 200.0)
GATE_BUDGET = "20.0"
MARGIN = 0.03
LIMITS = [
    "dev split only; one machine per platform; Linux and Windows are never pooled; not a test result and not a claim of detection",
    "cache-based replay of the behavioural scorer on 15 s windows (entity = program + uid 0); CADE, invariants and the other checkers are not replayed here (M4.0a covers the event-level engine)",
    "attack windows carry window-level labels; entity rows of an attack window include every entity in that window",
    "small n (Linux 4 runs per family, Windows 12); window AUROC is optimistic, the run-level bootstrap is the honest interval; three candidates per platform",
    "budget rows depend on the calibration span (Linux 1 h): rows that cannot be resolved are reported as not resolved, never extrapolated",
    "synthetic absorption fixtures are labelled SYNTHETIC and are not evidence of detection",
    "UNSCORABLE windows are excluded from both classes of the scorer that produced them and are never counted as benign",
]


def _dig(xs):
    return hashlib.sha256(json.dumps(xs, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _naneq(a, b):
    return (isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b)) or a == b


class Tap(RE.Candidate):
    """Delegates to a scorer and records what it was given, so every scorer can be shown to have seen identical windows."""

    def __init__(self, inner, ew):
        self.inner, self.ew = inner, ew
        self.name = inner.name
        self.eval_scores = None
        self.fit_digest = self.eval_digest = None

    def describe(self):
        return self.inner.describe()

    def fit(self, fit_windows, baseline_windows):
        self.fit_digest = _dig([[w["ws"], w["label"], w["run_id"]] for w in fit_windows] + [[w["ws"] for w in baseline_windows]])
        if hasattr(self.inner, "fit"):
            self.inner.fit(fit_windows, baseline_windows)

    def score_windows(self, windows):
        out = self.inner.score_windows(windows)
        if windows and len(windows) == len(self.ew) and windows[0] is self.ew[0]:
            self.eval_scores = list(out)
            self.eval_digest = _dig([[w["ws"], w["label"], w["run_id"], w["scenario_id"], w["p_start"]] for w in windows])
        return out

    def cost(self):
        return {}


def _row(b):
    if not b:
        return None
    keys = ("threshold", "calibration_alerts_per_day", "calibration_windows_tied_at_threshold", "eval_benign_tied_at_threshold", "benign_eval_incidents_per_day",
            "benign_eval_false_alarms_per_day", "working_day_false_alarms_per_day", "runs_detected", "runs", "run_recall_ci95")
    return {k: b.get(k) for k in keys}


def _evaluate(cand, bw, ew, split, budgets):
    tap = Tap(cand, ew)
    res = RE.evaluate(tap, bw, ew, budgets, split, fixed=(CAND.LIVE_ALERT, CAND.LIVE_CRITICAL), boot=0)
    return tap, {"name": cand.name, "score_digest": res["score_digest"], "window_ranking": res["ranking"], "budgets": {k: _row(v) for k, v in res["budgets"].items()},
                 "fixed": {k: {x: v.get(x) for x in ("runs_detected", "runs", "benign_eval_false_alarms_per_day", "window_recall")} for k, v in res["fixed"].items()}}


def _median_row(rows):
    rows = [r for r in rows if r]
    if not rows:
        return None
    return {"runs_detected": statistics.median(r["runs_detected"] for r in rows), "benign_eval_incidents_per_day": statistics.median(r["benign_eval_incidents_per_day"] for r in rows)}


def budget_ok(c_row, b_row):
    if not c_row or not b_row:
        return False, "budget row not resolved: not shown"
    c_inc, b_inc = c_row.get("benign_eval_incidents_per_day"), b_row.get("benign_eval_incidents_per_day")
    if c_inc is None or b_inc is None:
        return False, "incident rate missing: not shown"
    ok = c_row["runs_detected"] >= b_row["runs_detected"] and c_inc <= b_inc
    return ok, "candidate %s runs / %.1f incidents per day versus baseline %s / %.1f" % (c_row["runs_detected"], c_inc, b_row["runs_detected"], b_inc)


def gate(diff, c_budget, b_budget, nan_windows):
    g = {}
    md, ci, ci983 = diff["mean_diff"], diff["ci95"], diff["ci983"]
    g["G1_margin"] = {"pass": md is not None and md >= MARGIN, "value": md, "needed": MARGIN}
    g["G2_interval_above_zero"] = {"pass": bool(ci and ci[0] > 0), "ci95": ci, "ci983": ci983, "ci983_above_zero": bool(ci983 and ci983[0] > 0)}
    ok, why = budget_ok(c_budget, b_budget)
    g["G3_budget_not_worse"] = {"pass": ok, "detail": why}
    g["G4_reproducible"] = {"pass": None, "detail": "set by --compare of two independent runs"}
    g["G5_unscorable_not_benign"] = {"pass": True, "unscorable_windows": nan_windows, "detail": "excluded from both classes of that scorer, counted, never read as benign"}
    if all(g[k]["pass"] for k in ("G1_margin", "G2_interval_above_zero", "G3_budget_not_worse")):
        v = "ELIGIBLE_PENDING_REPRODUCTION"
    elif md is not None and md <= 0:
        v = "FAIL"
    else:
        v = "INCONCLUSIVE"
    return g, v


def run(base_cache, eval_cache, model, boot=1000, seeds=SC.SEEDS, with_snn=True, split="blocks", budgets=BUDGETS):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    RE._check_pair(bh, eh)
    forest = RE.LiveIsolationForest(model) if model else None
    rec = RECD.Recorder(forest)
    taps, ev, checks = {}, {}, {}
    names = rec.names
    # 1. the recorder's scores, each through the shared evaluate() path
    for s in RECD.SCORES:
        taps[s], ev[s] = _evaluate(RECD.View(rec, s), bw, ew, split, budgets)
    # 2. comparators
    comps = CAND.make_candidates("e1", model)
    for c in comps:
        taps[E1_NAMES[c.name]], ev[E1_NAMES[c.name]] = _evaluate(c, bw, ew, split, budgets)
    snn_names = []
    if with_snn:
        for sd in seeds:
            n = "snn_seed%d" % sd
            taps[n], ev[n] = _evaluate(SC.SnnVariant("snn", sd), bw, ew, split, budgets)
            snn_names.append(n)
    # 3. reconciliation: E0b (existing LiveReplay) equals the recorder's live final score on every window
    if forest is not None:
        e0b = CAND.LiveReplay(model, "blend")
        t0, ev["e0b_live_replay_blend"] = _evaluate(e0b, bw, ew, split, budgets)
        mism = 0
        for w in bw:
            if id(w) in e0b.baseline_scores and not _naneq(e0b.baseline_scores[id(w)], rec.win[id(w)]["live_final"]):
                mism += 1
        for a, b in zip(t0.eval_scores, taps["live_final"].eval_scores):
            mism += 0 if _naneq(a, b) else 1
        checks["recorder_final_equals_e0b"] = {"status": "PASS" if mism == 0 else "FAIL", "mismatched_windows": mism, "windows_compared": len(bw) + len(ew)}
    else:
        checks["recorder_final_equals_e0b"] = {"status": "NOT CHECKED", "reason": "no model: forest term absent (diagnostic mode)"}
    # 4. identical windows for every scorer
    fit_d = {n: t.fit_digest for n, t in taps.items()}
    ev_d = {n: t.eval_digest for n, t in taps.items()}
    ref_f, ref_e = fit_d["live_final"], ev_d["live_final"]
    off = sorted(n for n in taps if fit_d[n] != ref_f or ev_d[n] != ref_e)
    checks["identical_windows_labels_runs_split"] = {"status": "PASS" if not off else "FAIL", "scorers_checked": len(taps), "differing": off, "fit_digest": ref_f, "eval_digest": ref_e}
    bad = FZ.check()
    checks["frozen_files_unchanged"] = {"status": "PASS" if not bad else "FAIL", "files_checked": len(FZ.FROZEN), "changed": bad}
    # 5. statistics on benign + attack eval windows
    idx = [i for i, w in enumerate(ew) if w["label"] in ("benign", "malicious")]
    labels = [ew[i]["label"] == "malicious" for i in idx]
    groups = [AN.group_of(ew[i]) for i in idx]
    sc = {n: [t.eval_scores[i] for i in idx] for n, t in taps.items()}
    auc = {n: S.run_bootstrap(sc[n], labels, groups, boot, 0) for n in sc if not n.startswith("snn_seed")}
    snn_ok = bool(snn_names) and not any(n in off for n in snn_names)
    snn_aucs = [S.auroc(sc[n], labels) for n in snn_names]
    if snn_names:
        auc["snn_mean_of_seeds"] = {"auroc": round(sum(snn_aucs) / len(snn_aucs), 4), "per_seed": dict(zip(snn_names, snn_aucs)), "comparable_to_other_scorers": snn_ok}
    pool = [n for n in LIVE_SCORES + tuple(E1_NAMES.values())] + (["snn_mean_of_seeds"] if snn_ok else [])
    strongest = max(pool, key=lambda n: -1 if auc[n]["auroc"] is None else auc[n]["auroc"])
    base_sets = [sc[n] for n in snn_names] if strongest == "snn_mean_of_seeds" else [sc[strongest]]
    b_row = (_median_row([ev[n]["budgets"].get(GATE_BUDGET) for n in snn_names]) if strongest == "snn_mean_of_seeds" else ev[strongest]["budgets"].get(GATE_BUDGET))
    cand_res = {}
    for c in CANDIDATES:
        diff = S.paired_diff([sc[c]], base_sets, labels, groups, boot, 0)
        nan_w = {"benign": sum(1 for s, l in zip(sc[c], labels) if not l and math.isnan(s)), "attack": sum(1 for s, l in zip(sc[c], labels) if l and math.isnan(s))}
        g, verdict = gate(diff, ev[c]["budgets"].get(GATE_BUDGET), b_row, nan_w)
        vs_live = S.paired_diff([sc[c]], [sc["live_entity"]], labels, groups, boot, 0)
        cand_res[c] = {"auroc": auc[c], "paired_vs_strongest_baseline": diff, "paired_vs_live_entity": vs_live, "gate": g, "verdict": verdict,
                       "by_family": AN.by_family(sc[c], [ew[i] for i in idx], boot), "budgets": ev[c]["budgets"], "unscorable_windows": nan_w}
    out_ev = {n: v for n, v in ev.items() if not n.startswith("snn_seed")}
    if snn_names:
        out_ev["snn_seeds"] = {"seeds": list(seeds), "median_budget_row_%s" % GATE_BUDGET: b_row if strongest == "snn_mean_of_seeds" else _median_row([ev[n]["budgets"].get(GATE_BUDGET) for n in snn_names]),
                               "score_digests": {n: ev[n]["score_digest"] for n in snn_names}}
    ew_used = [ew[i] for i in idx]
    res = {"milestone": "M4.1d", "platform": bh["platform"], "host": bh["host"], "split": split, "model": os.path.basename(model) if model else None,
           "windows": {"baseline": len(bw), "eval": len(ew), "eval_scored": len(idx), "attack_runs": len({g for g, l in zip(groups, labels) if l})},
           "preregistered": {"candidates": list(CANDIDATES), "margin": MARGIN, "gate_budget_per_day": GATE_BUDGET, "bootstrap_resamples": boot, "top_k": AG.TOP_K, "clip_z": AG.CLIP},
           "checks": checks, "strongest_valid_baseline": strongest, "baseline_pool": pool, "auroc_by_scorer": auc, "candidates": cand_res, "evaluations": out_ev,
           "per_feature": AN.feature_tables(rec, ew_used, max(boot // 2, 100)), "availability": {"baseline": AN.availability(bw, names), "eval": AN.availability(ew, names)},
           "distributions": AN.distributions(rec, bw, ew), "independence": AN.feature_independence(rec, ew), "absorption_real": AN.round_over_round(rec, ew), "cold_start": AN.cold_start(rec, ew),
           "absorption_synthetic": {"drift_and_step": AB.synthetic_drift(bw), "rename": AB.synthetic_rename(bw)}, "entity_cap": AB.entity_cap_headroom(bw, ew), "limits": list(LIMITS)}
    res["provenance"] = {"base_cache": {"file": os.path.basename(base_cache), "events_sha256": bh["events"]["sha256"], "capture_sha256": bh["capture"]["sha256"]},
                         "eval_cache": {"file": os.path.basename(eval_cache), "events_sha256": eh["events"]["sha256"], "capture_sha256": eh["capture"]["sha256"]}, "code_sha": _git()}
    core = {k: res[k] for k in ("platform", "windows", "preregistered", "checks", "strongest_valid_baseline", "auroc_by_scorer", "candidates", "evaluations", "per_feature", "availability",
                                "distributions", "independence", "absorption_real", "cold_start", "absorption_synthetic", "entity_cap")}
    res["digest_m41d"] = _dig(core)
    return res


def _git():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=os.path.dirname(os.path.abspath(__file__)), text=True).strip()
    except Exception:
        return "unknown"


def compare(a, b):
    x, y = json.load(open(a)), json.load(open(b))
    same = x["digest_m41d"] == y["digest_m41d"]
    return {"first": x["digest_m41d"], "second": y["digest_m41d"], "reproducible": same, "platform": x["platform"],
            "verdicts_first": {c: x["candidates"][c]["verdict"] for c in x["candidates"]}, "verdicts_second": {c: y["candidates"][c]["verdict"] for c in y["candidates"]}}


def render(r):
    L = ["M4.1d behavioural scorer measurement  %s (%s)  code %s  digest_m41d %s" % (r["platform"], r["host"], r["provenance"]["code_sha"][:10], r["digest_m41d"]),
         "checks: %s" % {k: v["status"] for k, v in r["checks"].items()}, "windows: %s" % r["windows"], "strongest valid baseline: %s" % r["strongest_valid_baseline"], "", "AUROC (window level, run-bootstrap 95%):"]
    for n, a in r["auroc_by_scorer"].items():
        L.append("  %-22s %s %s" % (n, a.get("auroc"), a.get("ci95") or ""))
    L.append("")
    for c, v in r["candidates"].items():
        d = v["paired_vs_strongest_baseline"]
        L.append("CANDIDATE %-7s verdict %s  diff vs strongest %s ci95 %s ci98.3 %s  vs live_entity %s ci95 %s  unscorable windows %s" % (
            c, v["verdict"], d["mean_diff"], d["ci95"], d["ci983"], v["paired_vs_live_entity"]["mean_diff"], v["paired_vs_live_entity"]["ci95"], v["unscorable_windows"]))
        for k, g in v["gate"].items():
            L.append("    %s: %s" % (k, {x: y for x, y in g.items()}))
        L.append("    by family: %s" % {f: (x["auroc"], x["ci95"], x["attack_runs"]) for f, x in v["by_family"].items()})
        L.append("    budgets (runs detected / incidents per day): %s" % {b: ((x["runs_detected"], round(x["benign_eval_incidents_per_day"], 1)) if x and x.get("benign_eval_incidents_per_day") is not None else None) for b, x in v["budgets"].items()})
    L += ["", "zero in every vector (baseline): %s" % r["availability"]["baseline"]["zero_in_every_vector"], "zero in every vector (eval): %s" % r["availability"]["eval"]["zero_in_every_vector"],
          "cold start: %s" % r["cold_start"], "entity cap: %s" % r["entity_cap"], "absorption (real): %s" % {k: r["absorption_real"][k] for k in ("scenarios_comparable", "scenarios_where_last_round_below_first", "attack_windows", "attack_windows_below_live_alert_learned_by_baseline")},
          "synthetic: %s" % json.dumps(r["absorption_synthetic"])[:1500], "", "LIMITS"] + ["  - " + x for x in r["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="run_m41d")
    p.add_argument("--base-cache"), p.add_argument("--eval-cache"), p.add_argument("--model", default=RE.DEFAULT_MODEL)
    p.add_argument("--json", default=""), p.add_argument("--text", default=""), p.add_argument("--boot", type=int, default=1000)
    p.add_argument("--no-snn", action="store_true"), p.add_argument("--compare", nargs=2)
    a = p.parse_args(argv)
    if a.compare:
        print(json.dumps(compare(*a.compare), indent=1))
        return 0 if compare(*a.compare)["reproducible"] else 3
    r = run(a.base_cache, a.eval_cache, a.model or None, a.boot, with_snn=not a.no_snn)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=1, default=str)
    txt = render(r)
    if a.text:
        with open(a.text, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
    print(txt)
    return 3 if any(v["status"] == "FAIL" for v in r["checks"].values()) else 0


if __name__ == "__main__":
    sys.exit(main())
