"""Research programme, part 2: a small REUSABLE runner and experiment E0, the reference row for "what we ship".
Offline and read-only. It scores cached windows (research_cache.py) with candidate scorers on the SAME windows, baseline split, budgets and incident counting as
family_eval, and reports false alarms per day, recall per run and attack family, AUROC, PR-AUC, latency and resource use. It trains nothing, saves no model, changes no
live code, threshold or model, and never reads a label to score.

  python3 -m model_pipeline.gie.research_eval e0 --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl [--model data/models/isolation_forest.onnx] \
      [--budgets 20,50,100,200] [--split blocks] [--json OUT]

E0 = the Isolation Forest the platform ships (data/models/isolation_forest.onnx), scored through the REAL runtime code (inference/runtime.py: same input order, same offset
and normalisation), on the exact v1 17-feature vectors the live engine builds, one vector per entity (program name + uid) per 15 s window. A window's score is the highest
entity score in it (an operator sees an alert if any entity alerts). Nothing is fitted or calibrated on the model's side: the model is used as shipped. The alert
threshold for a budget comes from the baseline's CALIBRATION blocks only (as for every other scorer); the baseline's other blocks, which the model never saw, give the
false-alarm rate on a normal working day.

What E0 is NOT, and says so in every report:
  * the live alert is 0.7 x (per-entity EWMA baseline score) + 0.3 x (this forest score) with invariants and drift checks on top; E0 measures the forest alone;
  * the shipped file is trained on 1,000 synthetic windows (data/models/training_metadata.json), not on this machine's data;
  * the cryptographic signature is NOT verified here (the verifier writes state files and reads key folders); the file's sha256 is compared with the manifest instead;
  * the export has no uid column and the live engine sees more fields than the export keeps, so the replay is an approximation of the live input (the report lists it);
  * features that have no source on Windows are constant zero (see the activity table); the forest scores that zero as 'normal', which is a property of the shipped input."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import statistics
import sys
import time
from collections import defaultdict

import numpy as np

from . import family_eval as F
from . import research_cache as RC

DAY_S = F.DAY_S
DEFAULT_MODEL = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "models", "isolation_forest.onnx")


class Candidate:
    """A scorer over cached windows. score_windows returns one float per window (NaN = could not score: never 0)."""
    name = "candidate"

    def describe(self):
        return {"name": self.name}

    def score_windows(self, windows):
        raise NotImplementedError

    def cost(self):
        return {}


class LiveIsolationForest(Candidate):
    name = "e0_shipped_isolation_forest"

    def __init__(self, model_path):
        self.path = os.path.abspath(model_path)
        if not os.path.exists(self.path):
            raise RC.CacheError("model not found: %s" % self.path)
        self.sha256 = RC.file_sha256(self.path)
        self.manifest_sha256 = None
        try:
            with open(self.path + ".sig", encoding="utf-8") as fh:
                self.manifest_sha256 = json.load(fh).get("manifest", {}).get("sha256")
        except (OSError, ValueError):
            pass
        self.meta = {}
        mp = os.path.join(os.path.dirname(self.path), "training_metadata.json")
        if os.path.exists(mp):
            with open(mp, encoding="utf-8") as fh:
                self.meta = json.load(fh)
        rss0 = _rss_mb()
        t0 = time.perf_counter()
        self.rt = self._load_runtime()
        self.load_ms = (time.perf_counter() - t0) * 1000.0
        self.rss_after_load_mb, self.rss_before_load_mb = _rss_mb(), rss0
        self.latencies_ms = []

    def _load_runtime(self):
        """The real runtime class does the scoring. Its signature check is replaced for this one load by a hash comparison with the signed manifest, because the real
        verifier writes a state file next to the model and may read key folders; both would change files, which this research code never does."""
        from inference import runtime as R
        if self.manifest_sha256 is not None and self.manifest_sha256 != self.sha256:
            raise RC.CacheError("the model's sha256 differs from its manifest: refusing to score with it")
        saved = (R.MODELS_DIR, R.verify_model)
        R.MODELS_DIR = os.path.dirname(self.path)
        R.verify_model = lambda p: True
        try:
            rt = R.GhostONNXRuntime(os.path.basename(self.path)[:-5] if self.path.endswith(".onnx") else os.path.basename(self.path))
        finally:
            R.MODELS_DIR, R.verify_model = saved
        if rt.session is None:
            raise RC.CacheError("the model did not load")
        return rt

    def describe(self):
        return {"name": self.name, "model": os.path.basename(self.path), "model_sha256": self.sha256, "model_bytes": os.path.getsize(self.path),
                "manifest_sha256": self.manifest_sha256, "hash_matches_signed_manifest": (self.manifest_sha256 == self.sha256) if self.manifest_sha256 else None,
                "signature_cryptographically_verified": False,
                "model_carries_offset": self.rt._offset is not None,
                "scale_note": ("the model carries its own offset: the score equals the sklearn path" if self.rt._offset is not None else
                               "the model has no ghost_offset: the runtime's legacy formula applies, so the 0..1 SCALE is approximate (rank metrics such as AUROC are unaffected)"),
                "training_metadata": self.meta}

    def entity_scores(self, window):
        out = {}
        for ent, vec in window["v1"].items():
            r = self.rt.infer([0.0 if (isinstance(x, float) and math.isnan(x)) else x for x in vec])
            if not r["available"]:
                raise RC.CacheError("the runtime returned 'unavailable'")
            self.latencies_ms.append(r["latency_ms"])
            out[ent] = r["score"]
        return out

    def score_windows(self, windows):
        res = []
        for w in windows:
            s = self.entity_scores(w)
            res.append(max(s.values()) if s else float("nan"))
        return res

    def cost(self):
        lat = sorted(self.latencies_ms)
        return {"model_load_ms": round(self.load_ms, 1), "rss_mb_before_load": round(self.rss_before_load_mb, 1), "rss_mb_after_load": round(self.rss_after_load_mb, 1),
                "single_vector_ms": ({"median": round(statistics.median(lat), 4), "p95": round(lat[int(0.95 * (len(lat) - 1))], 4), "max": round(lat[-1], 4), "n": len(lat)} if lat else None),
                "note": "one entity vector per call, as the live engine scores; measured on the evaluation machine, not on the endpoint"}


def _rss_mb():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _wilson(k, n):
    from . import bench as B
    return B.wilson(k, n)


def _rank_metrics(scores, labels):
    """Window-level AUROC and PR-AUC (attack = positive). NaN scores are excluded and counted. Windows of one run are correlated, so these are optimistic; run-level
    intervals come in a later step of the programme."""
    s, y = [], []
    for a, b in zip(scores, labels):
        if not (isinstance(a, float) and math.isnan(a)):
            s.append(a)
            y.append(1 if b else 0)
    y_ = np.array(y)
    if not len(y_) or y_.sum() == 0 or y_.sum() == len(y_):
        return {"auroc": None, "pr_auc": None, "n_scored": len(y_), "n_nan": len(scores) - len(y_)}
    from sklearn.metrics import average_precision_score, roc_auc_score
    return {"auroc": round(float(roc_auc_score(y_, s)), 4), "pr_auc": round(float(average_precision_score(y_, s)), 4), "n_scored": len(y_), "n_nan": len(scores) - len(y_)}


def _bootstrap_rank(scores, labels, groups, B, seed=0):
    """95 % percentile interval for AUROC and PR-AUC when whole RUNS (not windows) are resampled with replacement. Windows of one run stay together."""
    if not B:
        return None
    keys = sorted(set(groups), key=str)
    idx = defaultdict(list)
    for i, g in enumerate(groups):
        idx[g].append(i)
    s_, y_ = np.array(scores, dtype=float), np.array([1 if x else 0 for x in labels])
    ok = ~np.isnan(s_)
    rng = np.random.default_rng(seed)
    from sklearn.metrics import average_precision_score, roc_auc_score
    a, p = [], []
    for _ in range(B):
        pick = [keys[j] for j in rng.integers(0, len(keys), len(keys))]
        ii = np.array([i for g in pick for i in idx[g]], dtype=int)
        ii = ii[ok[ii]]
        if not len(ii) or y_[ii].sum() in (0, len(ii)):
            continue
        a.append(roc_auc_score(y_[ii], s_[ii]))
        p.append(average_precision_score(y_[ii], s_[ii]))
    if len(a) < 20:
        return None
    q = lambda v: [round(float(np.quantile(v, 0.025)), 4), round(float(np.quantile(v, 0.975)), 4)]
    return {"auroc_ci95": q(a), "pr_auc_ci95": q(p), "resamples_used": len(a), "unit": "run (benign periods and attack runs resampled with their windows)", "seed": seed}


def _fixed_row(t, benign, attack, runs, fit, fit_s, ben_span, fit_span):
    """Alerts at a threshold that was NOT calibrated here (for example the live 0.65): strictly above it."""
    flag = lambda s: (not math.isnan(s)) and s > t
    fa = sum(1 for _, s in benign if flag(s))
    det = sum(1 for rs in runs.values() if any(flag(s) for _, s in rs))
    return {"threshold": t, "benign_eval_false_alarms_per_day": (fa * DAY_S / ben_span) if ben_span else None,
            "working_day_false_alarms_per_day": (sum(1 for s in fit_s if flag(s)) * DAY_S / fit_span) if fit_span else None,
            "runs_detected": det, "runs": len(runs), "run_recall_ci95": _wilson(det, len(runs)),
            "window_recall": (sum(1 for _, s in attack if flag(s)) / len(attack)) if attack else None}


def feature_activity(base, eval_, v1_names):
    """Share of entity-windows in which each v1 feature is non-zero, for baseline, benign eval and attack eval windows, with the feature contract's own status. A feature
    that is zero everywhere has no source on this platform: the forest cannot use it, and zero there is not 'no attack'."""
    V1 = RC._v1_module()
    groups = {"baseline": base, "eval_benign": [w for w in eval_ if w["label"] == "benign"], "eval_attack": [w for w in eval_ if w["label"] == "malicious"]}
    out = {}
    for j, name in enumerate(v1_names):
        row = {}
        for g, ws in groups.items():
            tot = nz = 0
            for w in ws:
                for v in w["v1"].values():
                    tot += 1
                    nz += 1 if v[j] not in (0.0, 0) and not (isinstance(v[j], float) and math.isnan(v[j])) else 0
            row[g] = round(nz / tot, 4) if tot else None
        c = V1.FEATURE_CONTRACT.get(name, {})
        row["contract"] = "%s/%s" % (c.get("status", "?"), c.get("platform", "?"))
        out[name] = row
    return out


def evaluate(cand, base, eval_, budgets, split="blocks", fixed=(), boot=500):
    """One candidate, one baseline, one evaluation capture. Everything that is not a score (labels, runs, interpreters) is read from the cache afterwards."""
    fit, cal = F.split_baseline(base, mode=split)
    if hasattr(cand, "fit"):
        cand.fit(fit, base)          # a candidate that learns sees the FIT blocks only (E0b also streams the whole baseline day, in order, as the live engine would)
    cal_s, fit_s, ev_s = cand.score_windows(cal), cand.score_windows(fit), cand.score_windows(eval_)
    benign = [(w, s) for w, s in zip(eval_, ev_s) if w["label"] == "benign"]
    attack = [(w, s) for w, s in zip(eval_, ev_s) if w["label"] == "malicious"]
    ben_span, fit_span, cal_span = len(benign) * F.WINDOW_S, len(fit) * F.WINDOW_S, len(cal) * F.WINDOW_S
    runs = defaultdict(list)
    for w, s in attack:
        runs[(w["run_id"], w["scenario_id"])].append((w, s))
    res = {"candidate": cand.describe(), "baseline_split": split, "windows": {"baseline_fit": len(fit), "baseline_calibration": len(cal), "eval_benign": len(benign),
           "eval_attack": len(attack), "attack_runs": len(runs)}, "ranking": _rank_metrics([s for _, s in benign] + [s for _, s in attack], [False] * len(benign) + [True] * len(attack)),
           "resolution_per_day": DAY_S / cal_span if cal_span else None, "budgets": {}}
    res["ranking_ci"] = _bootstrap_rank([s for _, s in benign] + [s for _, s in attack], [False] * len(benign) + [True] * len(attack),
                                        [(w["run_id"], w["p_start"]) for w, _ in benign] + [(w["run_id"], w["p_start"]) for w, _ in attack], boot)
    res["fixed"] = {}
    for t in fixed:
        res["fixed"][str(t)] = _fixed_row(t, benign, attack, runs, fit, fit_s, ben_span, fit_span)
    digest = hashlib.sha256(json.dumps([None if math.isnan(x) else round(x, 9) for x in cal_s + fit_s + ev_s]).encode()).hexdigest()[:16]
    res["score_digest"] = digest
    for N in budgets:
        thr, cal_rate = F.threshold_for_budget(cal_s, cal_span, N)
        if thr is None:
            res["budgets"][str(N)] = None
            continue
        flag = lambda s: (not math.isnan(s)) and s > thr
        tied = lambda xs: sum(1 for x in xs if not math.isnan(x) and x == thr)
        fa = sum(1 for _, s in benign if flag(s))
        hit = sum(1 for _, s in attack if flag(s))
        per_run, by_sc, by_int, by_cell = {}, defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])
        for (rid, sid), rs in runs.items():
            f_ = [w for w, s in rs if flag(s)]
            lat = (min(w["ws"] for w in f_) + F.WINDOW_S - rs[0][0]["p_start"]) if f_ else None
            per_run[rid] = {"scenario": sid, "detected": bool(f_), "latency_s": lat}
            w0 = rs[0][0]
            for tab, key in ((by_sc, sid), (by_int, w0["interpreter"]), (by_cell, "%s/%s" % (w0["behaviour"], w0["interpreter"]))):
                tab[key][1] += 1
                tab[key][0] += 1 if f_ else 0
        lats = sorted(v["latency_s"] for v in per_run.values() if v["latency_s"] is not None)
        det = sum(1 for v in per_run.values() if v["detected"])
        ben_int = defaultdict(lambda: [0, 0])
        ben_wl = defaultdict(lambda: [0, 0])
        for w, s in benign:
            ben_int[w["interpreter"]][0] += 1 if flag(s) else 0
            ben_int[w["interpreter"]][1] += 1
            ben_wl[w["scenario_id"]][0] += 1 if flag(s) else 0
            ben_wl[w["scenario_id"]][1] += 1
        inc = F.incidents([(w["run_id"], w["ws"]) for w, s in benign if flag(s)])
        base_fa = sum(1 for s in fit_s if flag(s))
        res["budgets"][str(N)] = {
            "threshold": thr, "calibration_alerts_per_day": cal_rate,
            "requested_per_day": N, "windows_allowed_above_threshold": int(math.floor(N * cal_span / DAY_S)),
            "calibration_windows_tied_at_threshold": tied(cal_s), "eval_benign_tied_at_threshold": tied([s for _, s in benign]), "eval_attack_tied_at_threshold": tied([s for _, s in attack]),
            "benign_eval_false_alarms": fa, "benign_eval_false_alarms_per_day": (fa * DAY_S / ben_span) if ben_span else None,
            "benign_eval_incidents_per_day": (inc * DAY_S / ben_span) if ben_span else None,
            "working_day_false_alarms_per_day": (base_fa * DAY_S / fit_span) if fit_span else None,
            "window_precision": (hit / (hit + fa)) if (hit + fa) else None, "window_recall": (hit / len(attack)) if attack else None,
            "runs_detected": det, "runs": len(per_run), "run_recall": (det / len(per_run)) if per_run else None, "run_recall_ci95": _wilson(det, len(per_run)),
            "latency_s": ({"median": statistics.median(lats), "max": lats[-1], "runs": len(lats), "resolution_s": F.WINDOW_S} if lats else None),
            "by_behaviour": _by_behaviour(by_cell),
            "by_scenario": {k: "%d/%d" % tuple(v) for k, v in sorted(by_sc.items())},
            "by_interpreter": {k: "%d/%d" % tuple(v) for k, v in sorted(by_int.items())},
            "by_behaviour_interpreter": {k: "%d/%d" % tuple(v) for k, v in sorted(by_cell.items())},
            "benign_false_alarms_per_day_by_interpreter": {k: round(v[0] * DAY_S / (v[1] * F.WINDOW_S), 1) for k, v in sorted(ben_int.items())},
            "benign_false_alarms_by_workload": {k: "%d/%d" % tuple(v) for k, v in sorted(ben_wl.items()) if v[0]},
        }
    res["budget_table_notes"] = budget_notes(res)
    res["cost"] = cand.cost()
    return res


def _by_behaviour(cells):
    out = defaultdict(lambda: [0, 0])
    for k, v in cells.items():
        out[k.split("/")[0]][0] += v[0]
        out[k.split("/")[0]][1] += v[1]
    return {k: "%d/%d" % tuple(v) for k, v in sorted(out.items())}


def budget_notes(res):
    """Plain-language warnings about the budget table itself. Report-only: no number is changed. A threshold is the calibration score ranked just below the allowed
    number of alerts, and a window alerts only if its score is STRICTLY above it, so windows tied at the threshold never alert. Many ties, or a calibration span too
    short to tell two budgets apart, make different budgets share one threshold."""
    notes = []
    seen = {}
    for n, b in res["budgets"].items():
        if b is None:
            continue
        seen.setdefault(b["threshold"], []).append(n)
        if b["calibration_windows_tied_at_threshold"] > 1:
            notes.append("budget %s: %d calibration windows score exactly the threshold; none of them (or any evaluation window with that score: %d benign, %d attack) counts as an alert"
                         % (n, b["calibration_windows_tied_at_threshold"], b["eval_benign_tied_at_threshold"], b["eval_attack_tied_at_threshold"]))
        if b["calibration_alerts_per_day"] is not None and b["calibration_alerts_per_day"] < 0.75 * b["requested_per_day"]:
            notes.append("budget %s: the calibration data raises only %.1f alerts/day at this threshold, below the %s requested (ties or too few windows)" % (n, b["calibration_alerts_per_day"], n))
    for thr, ns in seen.items():
        if len(ns) > 1:
            notes.append("budgets %s all resolve to the same threshold %.4f: they are NOT separate operating points, so their rows are identical (calibration span %.1f h resolves steps of %.1f alerts/day)"
                         % (", ".join(ns), thr, res["windows"]["baseline_calibration"] * F.WINDOW_S / 3600.0, res["resolution_per_day"]))
    return notes


def _check_pair(bh, eh):
    if bh["role"] != "baseline" or eh["role"] != "eval":
        raise RC.CacheError("need a baseline cache and an evaluation cache (roles %s, %s)" % (bh["role"], eh["role"]))
    if (bh["host"], bh["platform"]) != (eh["host"], eh["platform"]):
        raise RC.CacheError("the two caches are for different hosts or platforms: platforms are never pooled")
    if bh["events"]["sha256"] == eh["events"]["sha256"]:
        raise RC.CacheError("the baseline and the evaluation cache come from the same events file")
    if not (bh["t1"] + F.WINDOW_S < eh["t0"] or eh["t1"] + F.WINDOW_S < bh["t0"]):
        raise RC.CacheError("the baseline and the evaluation periods overlap")


def render(res, header_b, header_e):
    c = res["candidate"]
    L_ = ["E0 shipped Isolation Forest, reference row (%s, %s)" % (header_b["host"], header_b["platform"]),
          "model %s sha256 %s; hash matches signed manifest: %s; signature cryptographically verified here: NO; %s" % (
              c["model"], c["model_sha256"][:16], c["hash_matches_signed_manifest"], c["scale_note"]),
          "training data of the shipped file: %s" % json.dumps(c["training_metadata"], sort_keys=True),
          "windows: %s; baseline split %s" % (res["windows"], res["baseline_split"]),
          "ranking (window level, optimistic): %s" % res["ranking"], ""]
    for n, b in res["budgets"].items():
        if b is None:
            L_.append("budget %s/day: cannot be resolved (baseline too short)" % n)
            continue
        L_ += ["budget %s alerts/day (baseline calibration)  threshold %.4f (calibration %.1f/day; one calibration alert = %.1f/day)" % (n, b["threshold"], b["calibration_alerts_per_day"], res["resolution_per_day"]),
               "  false alarms/day: dev benign windows %.1f (incidents %.1f) | normal working day (baseline blocks the model never saw) %.1f" % (
                   b["benign_eval_false_alarms_per_day"], b["benign_eval_incidents_per_day"], b["working_day_false_alarms_per_day"]),
               "  attack: runs %d/%d (95%% CI %s), window recall %s, precision %s, latency %s" % (b["runs_detected"], b["runs"], b["run_recall_ci95"],
                   "n/a" if b["window_recall"] is None else "%.0f%%" % (100 * b["window_recall"]), "n/a" if b["window_precision"] is None else "%.0f%%" % (100 * b["window_precision"]), b["latency_s"]),
               "  by behaviour/interpreter: %s" % b["by_behaviour_interpreter"],
               "  benign false alarms by workload: %s" % b["benign_false_alarms_by_workload"]]
    if res.get("budget_table_notes"):
        L_ += ["", "BUDGET TABLE WARNINGS:"] + ["  ! " + x for x in res["budget_table_notes"]]
    L_ += ["", "cost: %s" % res["cost"], "score digest %s" % res["score_digest"], "",
           "v1 feature activity (share of entity-windows non-zero; a feature that is 0 everywhere has no source on this platform):"]
    for k, v in res["feature_activity"].items():
        L_.append("  %-24s baseline %s eval-benign %s eval-attack %s  contract %s" % (k, v["baseline"], v["eval_benign"], v["eval_attack"], v["contract"]))
    L_ += ["", "LIMITS (always printed):"] + ["  - " + x for x in res["limits"]]
    return "\n".join(L_)


LIMITS = [
    "E0 measures the forest alone; the live alert also uses a per-entity EWMA baseline score (0.7 weight), invariants and drift checks, which are not replayed here",
    "the shipped model is trained on synthetic windows, not on this machine; this row shows how the shipped file behaves on this machine's data, not how a model trained here would",
    "windows are fixed 15 s event-time windows; live windows start at an entity's first event and expire on receive time; entity = program name as exported + uid 0 (the export has no uid column)",
    "the export keeps a subset of the fields the live engine sees (no uid, no separate path field); the exec path is read from the exported 'file' column",
    "one machine; attacks and look-alikes written by us; run recall rests on 3 rounds per scenario; windows of one run are correlated, so window-level AUROC/PR-AUC are optimistic",
    "per-day figures are extrapolated from the windows used; the dev benign windows are back-to-back heavy workloads, so the dev figure overstates a real day; the working-day figure uses the baseline blocks the model never saw",
    "this is a dev-split measurement; it is not a test result and not a claim of detection accuracy",
]


def run_e0(base_cache, eval_cache, model, budgets, split="blocks", check_sources=None):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    _check_pair(bh, eh)
    cand = LiveIsolationForest(model)
    res = evaluate(cand, bw, ew, budgets, split)
    res["feature_activity"] = feature_activity(bw, ew, bh["v1_names"])
    res["limits"] = LIMITS
    res["provenance"] = {"base_cache": {"file": os.path.basename(base_cache), "events_sha256": bh["events"]["sha256"], "capture_sha256": bh["capture"]["sha256"], "code_sha256": bh["code_sha256"], "git_sha": bh["git_sha"]},
                         "eval_cache": {"file": os.path.basename(eval_cache), "events_sha256": eh["events"]["sha256"], "capture_sha256": eh["capture"]["sha256"], "code_sha256": eh["code_sha256"], "git_sha": eh["git_sha"]},
                         "window_s": F.WINDOW_S, "budgets": list(budgets), "versions": _versions(), "peak_rss_mb": round(_rss_mb(), 1)}
    return res, bh, eh


def _versions():
    out = {"python": sys.version.split()[0], "numpy": np.__version__}
    for m in ("onnxruntime", "sklearn"):
        try:
            out[m] = __import__(m).__version__
        except ImportError:
            out[m] = None
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e0 = sub.add_parser("e0", help="shipped Isolation Forest on the v1 vectors")
    e0.add_argument("--base-cache", required=True)
    e0.add_argument("--eval-cache", required=True)
    e0.add_argument("--model", default=DEFAULT_MODEL)
    e0.add_argument("--budgets", default="20,50,100,200")
    e0.add_argument("--split", default="blocks", choices=("halves", "blocks"))
    e0.add_argument("--json", default="")
    a = ap.parse_args(argv)
    budgets = [float(x) for x in a.budgets.split(",") if x]
    try:
        res, bh, eh = run_e0(os.path.expanduser(a.base_cache), os.path.expanduser(a.eval_cache), os.path.expanduser(a.model), budgets, a.split)
    except (RC.CacheError,) as e:
        print("research_eval: " + str(e), file=sys.stderr)
        return 2
    print(render(res, bh, eh))
    if a.json:
        out = os.path.expanduser(a.json)
        if os.path.exists(out):
            print("research_eval: %s exists: not overwritten" % out, file=sys.stderr)
            return 2
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
