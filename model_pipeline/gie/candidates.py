"""Research programme, part 3: conventional candidates for the shared evaluation (E1, E2) and the replay of the live EWMA score (E0b).
Offline, in memory. Nothing is saved, signed, deployed or written next to a model; the live detector files are only READ (the live baseline class is loaded as is).

FIXED BEFORE THE FIRST RUN (so no choice below was made after seeing a result):
  v5 input    : the whole-host v5 vector of each 15 s window. A feature is used only if it was observed in at least half of the fit windows (as the Z scorer does).
                x -> log1p(max(x, 0)); a value that is unobserved in a window is replaced by the fit median of that feature (it adds no distance; it is NOT read as zero),
                and the number of such cells is reported. Standardised with the fit mean and a standard deviation floored at 0.1 (log1p units).
  E1          : Mahalanobis (covariance shrunk 0.9 C + 0.1 I, as snn/baselines.py); robust covariance (sklearn MinCovDet, random_state 0, then the same shrinkage);
                EWMA-Mahalanobis (residual against an EWMA with alpha 0.3, reset after a time gap, same shrinkage).
  E2          : Isolation Forest, the shipped hyper-parameters (100 trees, contamination 0.05), seeds 42, 1, 2, 3, 4, trained HERE on the fit windows only:
                on v5 (whole host, same input as E1) and on v1 (one vector per entity, as the live model; window score = highest entity).
  E0b         : the live blend, replayed: per entity (program + uid) the real EntityBaseline (EWMA 60 % + population range 40 %, default Workstation archetype)
                scored before it learns, a window learns only if its final score is below the live alert threshold 0.65 (as engine._flush_window); final =
                0.7 x combined + 0.3 x shipped-forest score when that score is > 0 (as engine._flush_window; the shipped ONNX file, not the runtime-trained pickle the
                live engine uses). Not replayed: CADE drift, invariants, the other checkers.
Missing is never zero here and no label reaches a scorer."""
from __future__ import annotations

import importlib
import math
import os
import sys
import time
import types

import numpy as np

from . import family_eval as F
from . import research_cache as RC
from .research_eval import Candidate, LiveIsolationForest, _rss_mb

USABLE_MIN = 0.5
STD_FLOOR = 0.1
SHRINK = 0.9
EWMA_ALPHA = 0.3
IF_SEEDS = (42, 1, 2, 3, 4)
LIVE_ALERT = 0.65
LIVE_CRITICAL = 0.85
_BEH = None


def _live_baseline_module():
    """detection/behavioral/baseline.py, loaded as the live code is written but without importing the live engine package."""
    global _BEH
    if _BEH is None:
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "detection", "behavioral")
        pkg = types.ModuleType("ghost_beh_research")
        pkg.__path__ = [root]
        sys.modules["ghost_beh_research"] = pkg
        _BEH = importlib.import_module("ghost_beh_research.baseline")
    return _BEH


def _matrix(windows):
    """-> (X float array [n, f] with NaN where unobserved, observed mask). v5 whole-host vectors."""
    X = np.array([[np.nan if a is None else a for a in w["v5_host"]["x"]] for w in windows], dtype=float)
    M = np.array([w["v5_host"]["m"] for w in windows], dtype=bool) & ~np.isnan(X)
    return X, M


class V5Input:
    """Fit-window statistics and the transform every v5 candidate shares."""

    def fit(self, windows):
        X, M = _matrix(windows)
        if not len(X):
            raise RC.CacheError("no fit windows")
        self.usable = M.mean(axis=0) >= USABLE_MIN
        if not self.usable.any():
            raise RC.CacheError("no v5 feature was observed in half of the fit windows")
        L = np.log1p(np.maximum(np.where(M, X, 0.0), 0.0))
        self.med = np.array([np.median(L[M[:, j], j]) if M[:, j].any() else 0.0 for j in range(X.shape[1])])
        Lf = np.where(M, L, self.med)
        self.mu = Lf.mean(axis=0)
        self.sd = np.maximum(Lf.std(axis=0), STD_FLOOR)
        self.n_features, self.n_usable = X.shape[1], int(self.usable.sum())
        return self

    def raw(self, windows):
        """log1p values with unobserved cells at the fit median, usable columns only; also the count of imputed cells."""
        X, M = _matrix(windows)
        L = np.log1p(np.maximum(np.where(M, X, 0.0), 0.0))
        out = np.where(M, L, self.med)[:, self.usable]
        return out, int((~M[:, self.usable]).sum()), int(M[:, self.usable].size)

    def z(self, windows):
        L, imputed, cells = self.raw(windows)
        self.imputed_cells, self.total_cells = imputed, cells
        return (L - self.mu[self.usable]) / self.sd[self.usable]


def _shrunk_precision(Z_or_cov, is_cov=False):
    C = Z_or_cov if is_cov else np.cov(Z_or_cov.T)
    C = np.atleast_2d(C)
    C = SHRINK * C + (1.0 - SHRINK) * np.eye(len(C))
    return np.linalg.inv(C)


def _md(Z, loc, P):
    D = Z - loc
    return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", D, P, D), 0.0))


def _ordered(windows):
    return sorted(range(len(windows)), key=lambda i: windows[i]["ws"])


class _Timed(Candidate):
    """Shared bookkeeping: fit time, per-window scoring time, memory."""
    seed = None

    def _t(self, label, fn):
        t0 = time.perf_counter()
        r = fn()
        setattr(self, label, (time.perf_counter() - t0) * 1000.0)
        return r

    def cost(self):
        n = max(getattr(self, "scored", 0), 1)
        return {"fit_ms": round(getattr(self, "fit_ms", 0.0), 1), "score_ms_per_window": round(getattr(self, "score_ms", 0.0) / n, 4), "scored_windows": getattr(self, "scored", 0),
                "peak_rss_mb": round(_rss_mb(), 1), "note": "measured on the evaluation machine in one batch call, not on the endpoint"}

    def _scored(self, fn, windows):
        t0 = time.perf_counter()
        r = fn()
        self.score_ms = getattr(self, "score_ms", 0.0) + (time.perf_counter() - t0) * 1000.0
        self.scored = getattr(self, "scored", 0) + len(windows)
        return r

    def fit(self, fit_windows, baseline_windows):
        raise NotImplementedError


class MahalanobisV5(_Timed):
    name = "e1_mahalanobis_v5"

    def describe(self):
        return {"name": self.name, "input": "v5 whole-host, log1p, fit-median imputation, usable features only", "covariance": "empirical, shrunk 0.9/0.1", "std_floor": STD_FLOOR,
                "features_used": "%d of %d" % (self.inp.n_usable, self.inp.n_features) if hasattr(self, "inp") else None}

    def fit(self, fit_windows, baseline_windows):
        def go():
            self.inp = V5Input().fit(fit_windows)
            Z = self.inp.z(fit_windows)
            self.loc = np.zeros(Z.shape[1])
            self.P = _shrunk_precision(Z)
        self._t("fit_ms", go)

    def score_windows(self, windows):
        return self._scored(lambda: [float(x) for x in _md(self.inp.z(windows), self.loc, self.P)], windows)


class RobustCovV5(MahalanobisV5):
    name = "e1_robust_covariance_v5"

    def describe(self):
        d = super().describe()
        d["covariance"] = "sklearn MinCovDet (random_state 0), then shrunk 0.9/0.1"
        return d

    def fit(self, fit_windows, baseline_windows):
        from sklearn.covariance import MinCovDet

        def go():
            self.inp = V5Input().fit(fit_windows)
            Z = self.inp.z(fit_windows)
            mcd = MinCovDet(random_state=0).fit(Z)
            self.loc = mcd.location_
            self.P = _shrunk_precision(mcd.covariance_, is_cov=True)
            self.support = int(mcd.support_.sum())
        self._t("fit_ms", go)

    def describe(self):
        d = super().describe()
        d["mcd_support_windows"] = getattr(self, "support", None)
        return d


class EwmaMahalanobisV5(MahalanobisV5):
    name = "e1_ewma_mahalanobis_v5"

    def describe(self):
        d = super().describe()
        d["covariance"] = "residual against EWMA (alpha %.1f, reset after a time gap), then shrunk 0.9/0.1" % EWMA_ALPHA
        return d

    @staticmethod
    def _resid(Z, windows):
        order = _ordered(windows)
        R = np.zeros_like(Z)
        e, prev = None, None
        for i in order:
            if e is None or windows[i]["ws"] - prev > F.WINDOW_S + 1e-6:
                e = Z[i].copy()
            R[i] = Z[i] - e
            e = EWMA_ALPHA * Z[i] + (1 - EWMA_ALPHA) * e
            prev = windows[i]["ws"]
        return R

    def fit(self, fit_windows, baseline_windows):
        def go():
            self.inp = V5Input().fit(fit_windows)
            Z = self.inp.z(fit_windows)
            self.loc = np.zeros(Z.shape[1])
            self.P = _shrunk_precision(self._resid(Z, fit_windows))
        self._t("fit_ms", go)

    def score_windows(self, windows):
        return self._scored(lambda: [float(x) for x in _md(self._resid(self.inp.z(windows), windows), self.loc, self.P)], windows)


class IsolationForestV5(_Timed):
    def __init__(self, seed):
        self.seed = seed
        self.name = "e2_isolation_forest_v5_seed%d" % seed

    def describe(self):
        return {"name": self.name, "input": "v5 whole-host as E1", "trees": 100, "contamination": 0.05, "random_state": self.seed, "trained_on": "fit windows of this machine's baseline only",
                "features_used": "%d of %d" % (self.inp.n_usable, self.inp.n_features) if hasattr(self, "inp") else None}

    def fit(self, fit_windows, baseline_windows):
        from sklearn.ensemble import IsolationForest

        def go():
            self.inp = V5Input().fit(fit_windows)
            self.m = IsolationForest(n_estimators=100, contamination=0.05, random_state=self.seed).fit(self.inp.z(fit_windows))
        self._t("fit_ms", go)

    def score_windows(self, windows):
        return self._scored(lambda: [float(x) for x in -self.m.score_samples(self.inp.z(windows))], windows)


class IsolationForestV1(_Timed):
    def __init__(self, seed):
        self.seed = seed
        self.name = "e2_isolation_forest_v1_seed%d" % seed

    def describe(self):
        return {"name": self.name, "input": "v1 17 features, one vector per entity (program + uid), pooled; window score = highest entity", "trees": 100, "contamination": 0.05,
                "random_state": self.seed, "trained_on": "fit windows of this machine's baseline only (the shipped file is trained on synthetic data)"}

    @staticmethod
    def _rows(windows):
        rows, owner = [], []
        for k, w in enumerate(windows):
            for v in w["v1"].values():
                rows.append([0.0 if (x is None or (isinstance(x, float) and math.isnan(x))) else x for x in v])
                owner.append(k)
        return np.array(rows, dtype=float).reshape(len(owner), -1), owner

    def fit(self, fit_windows, baseline_windows):
        from sklearn.ensemble import IsolationForest

        def go():
            X, _ = self._rows(fit_windows)
            if not len(X):
                raise RC.CacheError("no v1 entity vectors in the fit windows")
            self.m = IsolationForest(n_estimators=100, contamination=0.05, random_state=self.seed).fit(X)
        self._t("fit_ms", go)

    def score_windows(self, windows):
        def go():
            X, owner = self._rows(windows)
            s = -self.m.score_samples(X) if len(X) else np.array([])
            out = [float("nan")] * len(windows)
            for sc, k in zip(s, owner):
                out[k] = sc if math.isnan(out[k]) else max(out[k], sc)
            return out
        return self._scored(go, windows)


class LiveReplay(_Timed):
    """E0b. Streams the baseline day and then the evaluation windows in time order through the real EntityBaseline per entity, with the shipped forest."""

    def __init__(self, model_path, mode="blend"):
        if mode not in ("ewma", "blend"):
            raise RC.CacheError("mode must be ewma or blend")
        self.mode = mode
        self.name = "e0b_live_replay_" + mode
        self.forest = LiveIsolationForest(model_path)
        self.B = _live_baseline_module()

        class Quiet(self.B.EntityBaseline):          # the real scoring and learning code; the only change is that nothing is read from or written to disk
            def _save(self):
                pass

            def _load(self):
                pass
        self.Quiet = Quiet
        self.bl = {}
        self.baseline_scores = None

    def describe(self):
        d = {"name": self.name, "replays": "real EntityBaseline (EWMA 60%% + population 40%%), learn only below %.2f" % LIVE_ALERT,
             "forest": self.forest.describe(), "not_replayed": "CADE drift, invariants, other checkers, the runtime-trained pickle the live engine would load"}
        if self.mode == "ewma":
            d["note"] = "entity baseline score only (no forest term)"
        else:
            d["note"] = "0.7 x entity/population score + 0.3 x shipped forest score when that is > 0"
        return d

    def _step(self, w):
        """One window, all its entities: score first, then learn (if below the live alert threshold). -> highest final score or nan."""
        best = float("nan")
        names = self.B.BEHAVIORAL_FEATURES
        iso = self.forest.entity_scores(w) if self.mode == "blend" else {}
        for ent, vec in w["v1"].items():
            fv = {n: (0.0 if (x is None or (isinstance(x, float) and math.isnan(x))) else x) for n, x in zip(names, vec)}
            b = self.bl.get(ent)
            if b is None:
                b = self.bl[ent] = self.Quiet(ent)
            combined = b.anomaly_score(fv)
            i = iso.get(ent, 0.0)
            final = 0.7 * combined + 0.3 * i if i > 0 else combined
            if final < LIVE_ALERT:
                b.update(fv)
            best = final if (math.isnan(best) or final > best) else best
        return best

    def fit(self, fit_windows, baseline_windows):
        def go():
            self.bl = {}
            self.baseline_scores = {}
            for i in _ordered(baseline_windows):
                self.baseline_scores[id(baseline_windows[i])] = self._step(baseline_windows[i])
        self._t("fit_ms", go)

    def score_windows(self, windows):
        if self.baseline_scores is not None and all(id(w) in self.baseline_scores for w in windows):
            return [self.baseline_scores[id(w)] for w in windows]
        def go():
            out = [float("nan")] * len(windows)
            for i in _ordered(windows):
                out[i] = self._step(windows[i])
            return out
        return self._scored(go, windows)

    def cost(self):
        c = super().cost()
        c["forest"] = self.forest.cost()
        c["entities_tracked"] = len(self.bl)
        return c


# ------------------------------------------------------------------ experiments (each is reported separately)
EXPERIMENTS = {
    "e1": "conventional distance baselines on v5: Mahalanobis, robust covariance, EWMA-Mahalanobis",
    "e2": "Isolation Forest trained on this machine's fit windows: v5 and v1, five seeds",
    "e0b": "replay of the live blend (EWMA entity baseline + population + shipped forest) on the v1 vectors",
}


def make_candidates(exp, model):
    if exp == "e1":
        return [MahalanobisV5(), RobustCovV5(), EwmaMahalanobisV5()]
    if exp == "e2":
        return [IsolationForestV5(s) for s in IF_SEEDS] + [IsolationForestV1(s) for s in IF_SEEDS]
    if exp == "e0b":
        return [LiveReplay(model, "ewma"), LiveReplay(model, "blend")]
    raise RC.CacheError("unknown experiment %r" % exp)


LIMITS = [
    "dev split only; one machine per run; platforms are never pooled; not a test result and not a claim of detection accuracy",
    "windows are fixed 15 s event-time windows; the export keeps fewer fields than the live engine sees; entity = program name + uid 0 (no uid column in the export)",
    "the baseline is split into alternating blocks: fit blocks train, calibration blocks set each budget's threshold (the calibration span, and so the step between budgets, is stated per run below)",
    "run recall rests on 3 rounds per scenario written by us; windows of one run are correlated, so window-level AUROC and PR-AUC are optimistic (run-level bootstrap intervals are given)",
    "per-day rates are extrapolated; the dev benign windows are back-to-back heavy workloads and overstate a real day; the working-day figure uses baseline blocks",
    "constants in the module header were fixed before the first run; the standard-deviation floor (0.1) and shrinkage (0.9/0.1) were not tuned",
]


def calibration_note(results):
    """The calibration span and the smallest step between alert budgets, computed from the run itself (never a constant: a 1 h Linux baseline and an 8 h Windows day differ)."""
    r = results[0]
    n = r["windows"]["baseline_calibration"]
    span_h = n * F.WINDOW_S / 3600.0
    step = r.get("resolution_per_day")
    return "this run's calibration blocks hold %d windows (%.2f h of baseline): thresholds resolve steps of %s alerts/day, and budgets below that step cannot be told apart (see the warnings)" % (
        n, span_h, "n/a" if not step else "%.1f" % step)


def run_experiment(exp, base_cache, eval_cache, model, budgets, split="blocks", fixed=None):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    from .research_eval import _check_pair, _versions, feature_activity
    _check_pair(bh, eh)
    fixed = (LIVE_ALERT, LIVE_CRITICAL) if (fixed is None and exp == "e0b") else (fixed or ())
    out = {"experiment": exp, "what": EXPERIMENTS[exp], "host": bh["host"], "platform": bh["platform"], "results": [], "limits": list(LIMITS)}
    from .research_eval import evaluate
    for cand in make_candidates(exp, model):
        r = evaluate(cand, bw, ew, budgets, split, fixed=fixed)
        if hasattr(cand, "inp"):
            r["candidate"]["imputed_cells"] = "%d of %d (unobserved, set to the fit median)" % (cand.inp.imputed_cells, cand.inp.total_cells) if hasattr(cand.inp, "imputed_cells") else None
        out["results"].append(r)
    out["limits"].append(calibration_note(out["results"]))
    out["provenance"] = {"base_cache": {"file": os.path.basename(base_cache), "events_sha256": bh["events"]["sha256"], "capture_sha256": bh["capture"]["sha256"], "git_sha": bh["git_sha"]},
                         "eval_cache": {"file": os.path.basename(eval_cache), "events_sha256": eh["events"]["sha256"], "capture_sha256": eh["capture"]["sha256"], "git_sha": eh["git_sha"]},
                         "budgets": list(budgets), "baseline_split": split, "versions": _versions(), "peak_rss_mb": round(_rss_mb(), 1)}
    return out


def _fmt(x, nd=1):
    return "n/a" if x is None else ("%.*f" % (nd, x))


def family_comparison(out):
    """Per attack family, side by side across the candidates of one experiment, at every budget: runs detected of runs, then the benign incidents per day that bought it."""
    R = out["results"]
    L_ = []
    names = [r["candidate"]["name"] for r in R]
    for n in R[0]["budgets"]:
        rows = [r["budgets"].get(n) for r in R]
        if not any(rows):
            continue
        fams = sorted({k for b in rows if b for k in b["by_behaviour"]})
        L_ += ["PER ATTACK FAMILY, budget %s alerts/day (runs detected; candidates in columns)" % n, "  %-18s" % "family" + "".join("%-30s" % x[:28] for x in names)]
        for f in fams:
            L_.append("  %-18s" % f + "".join("%-30s" % ((b["by_behaviour"].get(f) or "-") if b else "-") for b in rows))
        L_.append("  %-18s" % "benign incid./day" + "".join("%-30s" % (_fmt(b["benign_eval_incidents_per_day"], 0) if b else "-") for b in rows))
        L_.append("")
    return L_


def render_experiment(out):
    R = out["results"]
    L_ = ["%s: %s (%s, %s)" % (out["experiment"].upper(), out["what"], out["host"], out["platform"]), ""]
    for r in R:
        c = r["candidate"]
        L_.append("%s  digest %s" % (c["name"], r["score_digest"]))
        L_.append("  setup: %s" % {k: v for k, v in c.items() if k not in ("name", "forest", "training_metadata")})
        ci = r.get("ranking_ci") or {}
        L_.append("  AUROC %s %s | PR-AUC %s %s | windows %s" % (r["ranking"]["auroc"], ci.get("auroc_ci95", ""), r["ranking"]["pr_auc"], ci.get("pr_auc_ci95", ""), r["windows"]))
        for n, b in r["budgets"].items():
            if b is None:
                continue
            L_.append("  budget %-5s thr %.4f | FA/day dev-benign %s (incidents %s), working-day %s | runs %d/%d CI %s | by behaviour %s" % (
                n, b["threshold"], _fmt(b["benign_eval_false_alarms_per_day"]), _fmt(b["benign_eval_incidents_per_day"]), _fmt(b["working_day_false_alarms_per_day"]),
                b["runs_detected"], b["runs"], b["run_recall_ci95"], b["by_behaviour"]))
        for t, f in r.get("fixed", {}).items():
            L_.append("  FIXED live threshold %s (not calibrated here): FA/day dev-benign %s, working-day %s | runs %d/%d CI %s, window recall %s" % (
                t, _fmt(f["benign_eval_false_alarms_per_day"]), _fmt(f["working_day_false_alarms_per_day"]), f["runs_detected"], f["runs"], f["run_recall_ci95"], _fmt(f["window_recall"], 3)))
        if r.get("budget_table_notes"):
            L_ += ["  ! " + x for x in r["budget_table_notes"][:4]]
        L_.append("  cost: %s" % r["cost"])
        L_.append("")
    if out["experiment"] == "e2":
        for kind in ("v5", "v1"):
            rs = [r for r in R if "_%s_" % kind in r["candidate"]["name"]]
            for n in rs[0]["budgets"]:
                det = sorted(r["budgets"][n]["runs_detected"] for r in rs if r["budgets"][n])
                fa = sorted(r["budgets"][n]["benign_eval_false_alarms_per_day"] for r in rs if r["budgets"][n])
                au = sorted(r["ranking"]["auroc"] for r in rs if r["ranking"]["auroc"] is not None)
                if det:
                    L_.append("E2 %s over %d seeds, budget %s: runs detected min/median/max %s/%s/%s of %d; dev-benign FA/day %s/%s/%s; AUROC %s/%s/%s" % (
                        kind, len(rs), n, det[0], det[len(det) // 2], det[-1], rs[0]["budgets"][n]["runs"], _fmt(fa[0]), _fmt(fa[len(fa) // 2]), _fmt(fa[-1]), au[0], au[len(au) // 2], au[-1]))
        L_.append("")
    L_ += family_comparison(out)
    L_ += ["LIMITS:"] + ["  - " + x for x in out["limits"]] + ["provenance: %s" % out["provenance"]]
    return "\n".join(L_)


def main(argv=None):
    import argparse
    import json
    ap = argparse.ArgumentParser(description="E1 / E2 / E0b on cached windows (offline, read-only)")
    ap.add_argument("exp", choices=sorted(EXPERIMENTS))
    ap.add_argument("--base-cache", required=True)
    ap.add_argument("--eval-cache", required=True)
    ap.add_argument("--model", default=None)
    ap.add_argument("--budgets", default="20,50,100,200")
    ap.add_argument("--split", default="blocks", choices=("halves", "blocks"))
    ap.add_argument("--json", default="")
    a = ap.parse_args(argv)
    from .research_eval import DEFAULT_MODEL
    try:
        out = run_experiment(a.exp, os.path.expanduser(a.base_cache), os.path.expanduser(a.eval_cache), os.path.expanduser(a.model or DEFAULT_MODEL),
                             [float(x) for x in a.budgets.split(",") if x], a.split)
    except RC.CacheError as e:
        print("candidates: " + str(e), file=sys.stderr)
        return 2
    print(render_experiment(out))
    if a.json:
        j = os.path.expanduser(a.json)
        if os.path.exists(j):
            print("candidates: %s exists: not overwritten" % j, file=sys.stderr)
            return 2
        with open(j, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
