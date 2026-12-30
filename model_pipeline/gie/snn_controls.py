"""Research programme, E3: does the existing spiking reservoir (snn/model.py, unchanged) gain anything from temporal memory? Offline, in memory, dev split only.
  python3 -m model_pipeline.gie.snn_controls --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl [--json OUT]
The SNN is NOT modified, saved or promoted. Same cached windows, same fit/calibration split, same budgets, same incident counting as E0/E1/E2 (research_eval.evaluate).

FIXED BEFORE THE FIRST RUN
  input       : the v5 whole-host vector exactly as snn_eval feeds it (log1p, standardised with the fit mean and std + 1e-6, clipped at +-6 by the reservoir); state is reset
                where windows are more than two windows apart (the live rule). k = 16, n = 256, defaults of snn/model.py.
  seeds       : 7 (the seed of the earlier snn_eval run: a reproduction check) and 11, 13, 17, 19, 23, 29, 31, 37, 41. Ten seeds, listed here, never chosen afterwards.
  variants    : snn            the model as it is (recurrent weights, membrane carry-over between windows)
                zero_rec       the same seed with the recurrent weight matrix set to zero (input weights identical, so each seed is a pair); membrane leak still carries a trace
                reset_each     the reservoir is reset before EVERY window: no temporal memory at all (a stricter control than the one asked for, added because zero_rec keeps the leak)
                shuffled       fit, calibration and evaluation windows are put in random order inside each stretch of consecutive windows (breaks stay), per-seed permutation
                mahalanobis    snn/baselines.Mahalanobis on the SAME preprocessed input (no seed, no reservoir)
                ewma_mahalanobis  snn/baselines.EwmaMahalanobis (alpha 0.3, reset at breaks) on the same input
  temporal memory counts as shown ONLY IF snn beats BOTH zero_rec and reset_each by at least 0.03 mean window AUROC over the ten seeds, the paired run-level bootstrap 95 %
  interval of that mean difference excludes zero, and snn is ahead in at least 8 of 10 seeds. Otherwise it is reported as not shown.
  SNN beats the strongest conventional baseline only if, over the ten seeds, its mean AUROC is at least 0.03 above the better of mahalanobis and ewma_mahalanobis (paired
  run-level bootstrap interval excluding zero) AND at the 20/day budget its median runs detected is at least the baseline's with no more benign incidents per day. Even then no
  promotion: the programme also needs unseen-variant validation on three machines including Windows, which one machine cannot give."""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

from . import family_eval as F
from . import research_cache as RC
from . import research_eval as RE

SEEDS = (7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
VARIANTS = ("snn", "zero_rec", "reset_each", "shuffled")
BASELINES = ("mahalanobis", "ewma_mahalanobis")
MARGIN = 0.03
MIN_SEEDS_AHEAD = 8
def earlier_for(platform):
    """The earlier snn_eval numbers exist only for the Windows dev captures; on any other platform there is nothing to reproduce (never compare across machines)."""
    return EARLIER_SNN_EVAL if platform == "windows" else None


EARLIER_SNN_EVAL = {"seed": 7, "runs_detected": {"20": 24, "50": 31, "100": 34, "200": 45}, "note": "snn_eval on the 30 Dec 2026 Windows dev captures (blocks split)"}


def _x(windows):
    return np.array([[0.0 if a is None else a for a in w["v5_host"]["x"]] for w in windows], dtype=float)


def _order(windows):
    return sorted(range(len(windows)), key=lambda i: windows[i]["ws"])


def _breaks(ws):
    return [i for i in range(1, len(ws)) if ws[i] - ws[i - 1] > 2 * F.WINDOW_S]


def _segments(ws):
    b = [0] + _breaks(ws) + [len(ws)]
    return [(b[i], b[i + 1]) for i in range(len(b) - 1)]


class SnnVariant(RE.Candidate):
    """One SNN variant for one seed, with the fit/score protocol of research_eval."""

    def __init__(self, variant, seed):
        if variant not in VARIANTS:
            raise RC.CacheError("unknown variant %s" % variant)
        self.variant, self.seed = variant, seed
        self.name = "e3_%s_seed%d" % (variant, seed)

    def describe(self):
        return {"name": self.name, "variant": self.variant, "seed": self.seed, "n": 256, "k": self.k if hasattr(self, "k") else None,
                "reservoir": "snn/lif.py defaults" + (", recurrent weights zero" if self.variant == "zero_rec" else ""),
                "memory": {"snn": "recurrence + membrane carry-over", "zero_rec": "membrane carry-over only", "reset_each": "none (reset before every window)", "shuffled": "recurrence + carry-over, but window order destroyed"}[self.variant]}

    def _model(self, n_in):
        from snn.model import SNNModel
        m = SNNModel(n_in, n=256, k=self.k, seed=self.seed)
        if self.variant == "zero_rec":
            m.res.W = np.zeros_like(m.res.W)
        return m

    def _stream_order(self, ws, salt):
        """-> list of indices in the order the stream is presented. Sorted by time; shuffled variant permutes inside each stretch of consecutive windows."""
        idx = list(range(len(ws)))
        if self.variant != "shuffled":
            return idx
        rng = np.random.default_rng(self.seed * 1000003 + salt)
        out = []
        for a, b in _segments(ws):
            seg = idx[a:b]
            rng.shuffle(seg)
            out += seg
        return out

    def _states(self, X, ws, salt):
        """Spike-count states in the ORIGINAL window order. `ws` sorted ascending."""
        order = self._stream_order(ws, salt)
        Xo = X[order]
        S = np.zeros((len(X), self.m.n))
        m = self.m
        Z = (np.log1p(np.maximum(Xo, 0.0)) - m.mean) / m.std
        br = set(_breaks(ws))
        m.res.reset()
        for pos, z in enumerate(Z):
            if self.variant == "reset_each" or pos in br:
                m.res.reset()
            S[order[pos]] = m.res.step(z)
        return np.log1p(S)

    def fit(self, fit_windows, baseline_windows):
        ordr = _order(fit_windows)
        fw = [fit_windows[i] for i in ordr]
        X = _x(fw)
        self.k = min(16, max(2, len(fw) // 4))
        self.m = self._model(X.shape[1])
        L = np.log1p(np.maximum(X, 0.0))
        self.m.mean, self.m.std = L.mean(0), L.std(0) + 1e-6
        S = self._states(X, [w["ws"] for w in fw], salt=1)
        self.m.phi_mean = S.mean(0)
        _, sv, Vt = np.linalg.svd(S - self.m.phi_mean, full_matrices=False)
        self.m.comp = Vt[: self.k]
        self.m.var = (sv[: self.k] ** 2) / max(len(S) - 1, 1) + 1e-6
        self.m.res.reset()

    def score_windows(self, windows):
        ordr = _order(windows)
        ww = [windows[i] for i in ordr]
        salt = 2 + (len(windows) % 997)
        S = self._states(_x(ww), [w["ws"] for w in ww], salt)
        d = self.m._distance(S)
        out = [float("nan")] * len(windows)
        for pos, i in enumerate(ordr):
            out[i] = float(d[pos])
        return out


class SnnBaseline(RE.Candidate):
    """snn/baselines.py Mahalanobis or EwmaMahalanobis on exactly the input the SNN receives."""

    def __init__(self, kind):
        if kind not in BASELINES:
            raise RC.CacheError("unknown baseline %s" % kind)
        self.kind = kind
        self.name = "e3_" + kind

    def describe(self):
        return {"name": self.name, "input": "v5 whole-host, snn preprocessing (log1p, standardised, std + 1e-6)", "no_seed": True}

    def fit(self, fit_windows, baseline_windows):
        from snn import baselines as SB
        ordr = _order(fit_windows)
        fw = [fit_windows[i] for i in ordr]
        self.m = SB.Mahalanobis() if self.kind == "mahalanobis" else SB.EwmaMahalanobis()
        self.m.fit(_x(fw), _breaks([w["ws"] for w in fw]))

    def score_windows(self, windows):
        ordr = _order(windows)
        ww = [windows[i] for i in ordr]
        d = self.m.score(_x(ww), _breaks([w["ws"] for w in ww]))
        out = [float("nan")] * len(windows)
        for pos, i in enumerate(ordr):
            out[i] = float(d[pos])
        return out


def _auroc_of(scores, y):
    from sklearn.metrics import roc_auc_score
    return roc_auc_score(y, scores)


def paired_run_bootstrap(scores_a, scores_b, labels, groups, B=300, seed=0):
    """scores_a / scores_b: lists (one entry per seed) of per-window score lists, same windows. Resamples RUNS with replacement; per resample the AUROC of each seed is
    averaged and the two means subtracted (a minus b). -> dict(mean_diff, ci95, resamples). Windows of one run stay together."""
    keys = sorted(set(groups), key=str)
    idx = {}
    for i, g in enumerate(groups):
        idx.setdefault(g, []).append(i)
    y = np.array([1 if v else 0 for v in labels])
    A = [np.array(s, dtype=float) for s in scores_a]
    Bs = [np.array(s, dtype=float) for s in scores_b]
    full = float(np.mean([_auroc_of(s, y) for s in A]) - np.mean([_auroc_of(s, y) for s in Bs]))
    rng = np.random.default_rng(seed)
    diffs = []
    for _ in range(B):
        pick = [keys[j] for j in rng.integers(0, len(keys), len(keys))]
        ii = np.array([i for g in pick for i in idx[g]], dtype=int)
        if not len(ii) or y[ii].sum() in (0, len(ii)):
            continue
        diffs.append(np.mean([_auroc_of(s[ii], y[ii]) for s in A]) - np.mean([_auroc_of(s[ii], y[ii]) for s in Bs]))
    if len(diffs) < 20:
        return {"mean_diff": round(full, 4), "ci95": None, "resamples": len(diffs)}
    return {"mean_diff": round(full, 4), "ci95": [round(float(np.quantile(diffs, 0.025)), 4), round(float(np.quantile(diffs, 0.975)), 4)], "resamples": len(diffs)}


def temporal_verdict(auc_full, auc_ctrls, boots):
    """auc_*: per-seed AUROC lists (same seeds, same order). boots: one paired bootstrap dict per control. -> (shown: bool, reasons list). The pre-registered rule."""
    reasons, shown = [], True
    for name, auc_c, bt in zip(("zero_rec", "reset_each"), auc_ctrls, boots):
        d = np.array(auc_full) - np.array(auc_c)
        ahead = int((d > 0).sum())
        ok_margin = float(d.mean()) >= MARGIN
        ok_ci = bt["ci95"] is not None and bt["ci95"][0] > 0
        ok_seeds = ahead >= MIN_SEEDS_AHEAD
        reasons.append("vs %s: mean AUROC difference %.4f (needs >= %.2f: %s), paired run bootstrap 95%% interval %s (must exclude 0: %s), ahead in %d of %d seeds (needs >= %d: %s)" % (
            name, d.mean(), MARGIN, "yes" if ok_margin else "no", bt["ci95"], "yes" if ok_ci else "no", ahead, len(d), MIN_SEEDS_AHEAD, "yes" if ok_seeds else "no"))
        shown = shown and ok_margin and ok_ci and ok_seeds
    return shown, reasons


def beats_baseline(auc_snn, auc_base, boot, det20_snn, det20_base, inc20_snn, inc20_base):
    ok_margin = float(np.mean(auc_snn) - auc_base) >= MARGIN
    ok_ci = boot["ci95"] is not None and boot["ci95"][0] > 0
    ok_recall = det20_snn >= det20_base and inc20_snn <= inc20_base
    return bool(ok_margin and ok_ci and ok_recall), "mean AUROC difference %.4f (needs >= %.2f: %s), paired run bootstrap %s (excludes 0: %s), 20/day median runs %s vs %s and benign incidents/day %s vs %s (need >= and <=: %s)" % (
        np.mean(auc_snn) - auc_base, MARGIN, "yes" if ok_margin else "no", boot["ci95"], "yes" if ok_ci else "no", det20_snn, det20_base, inc20_snn, inc20_base, "yes" if ok_recall else "no")


def _stat(v):
    v = sorted(v)
    return {"min": v[0], "median": v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2.0, "max": v[-1], "mean": float(np.mean(v)), "values": v}


def run(base_cache, eval_cache, budgets=(20.0, 50.0, 100.0, 200.0), split="blocks", seeds=SEEDS, boot=300):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    RE._check_pair(bh, eh)
    fit, cal = F.split_baseline(bw, split)
    labels = [w["label"] == "malicious" for w in ew]
    groups = [(w["run_id"], w["p_start"]) for w in ew]
    res = {"experiment": "e3", "host": bh["host"], "platform": bh["platform"], "seeds": list(seeds), "variants": {}, "baselines": {}, "limits": LIMITS,
           "earlier_snn_eval": earlier_for(bh["platform"])}
    scores = {}
    for v in VARIANTS:
        rows = []
        scores[v] = []
        for s in seeds:
            c = SnnVariant(v, s)
            r = RE.evaluate(c, bw, ew, budgets, split, boot=0)
            scores[v].append(c.score_windows(ew))
            rows.append(r)
        res["variants"][v] = {"per_seed": [{"seed": s, "auroc": r["ranking"]["auroc"], "pr_auc": r["ranking"]["pr_auc"],
                                            "budgets": {n: (None if b is None else {"runs_detected": b["runs_detected"], "runs": b["runs"], "benign_incidents_per_day": b["benign_eval_incidents_per_day"],
                                                           "benign_false_alarms_per_day": b["benign_eval_false_alarms_per_day"], "working_day_alerts_per_day": b["working_day_false_alarms_per_day"],
                                                           "by_behaviour": b["by_behaviour"]}) for n, b in r["budgets"].items()},
                                            "digest": r["score_digest"]} for s, r in zip(seeds, rows)],
                              "auroc": _stat([r["ranking"]["auroc"] for r in rows]), "pr_auc": _stat([r["ranking"]["pr_auc"] for r in rows]),
                              "runs_detected": {n: _stat([r["budgets"][n]["runs_detected"] for r in rows]) for n in rows[0]["budgets"] if rows[0]["budgets"][n]},
                              "benign_incidents_per_day": {n: _stat([r["budgets"][n]["benign_eval_incidents_per_day"] for r in rows]) for n in rows[0]["budgets"] if rows[0]["budgets"][n]},
                              "cost": rows[0]["cost"] if rows[0].get("cost") else None, "describe": rows[0]["candidate"]}
    for b in BASELINES:
        c = SnnBaseline(b)
        r = RE.evaluate(c, bw, ew, budgets, split, boot=boot)
        scores[b] = [c.score_windows(ew)]
        res["baselines"][b] = {"auroc": r["ranking"]["auroc"], "pr_auc": r["ranking"]["pr_auc"], "ranking_ci": r.get("ranking_ci"), "digest": r["score_digest"],
                               "budgets": {n: (None if x is None else {"runs_detected": x["runs_detected"], "runs": x["runs"], "benign_incidents_per_day": x["benign_eval_incidents_per_day"],
                                                                     "by_behaviour": x["by_behaviour"]}) for n, x in r["budgets"].items()}}
    # per attack family at every budget: median (min, max) over seeds for the SNN variants, exact for the baselines; n comes from the data, never a constant
    fam = {}
    for n in [k for k in res["variants"]["snn"]["runs_detected"]]:
        row = {}
        for v in VARIANTS:
            acc, tot = {}, {}
            for ps in res["variants"][v]["per_seed"]:
                b_ = ps["budgets"].get(n)
                if b_:
                    for k, val in b_["by_behaviour"].items():
                        a_, t_ = val.split("/")
                        acc.setdefault(k, []).append(int(a_))
                        tot[k] = int(t_)
            row[v] = {k: {"median": _stat(x)["median"], "min": min(x), "max": max(x), "of": tot[k]} for k, x in sorted(acc.items())}
        for b in BASELINES:
            r_ = res["baselines"][b]["budgets"].get(n)
            if r_:
                row[b] = {k: {"median": int(val.split("/")[0]), "min": int(val.split("/")[0]), "max": int(val.split("/")[0]), "of": int(val.split("/")[1])} for k, val in sorted(r_["by_behaviour"].items())}
        fam[n] = row
    res["per_family"] = fam
    first_n = next(iter(fam))
    res["per_behaviour_20_per_day"] = {v: {k: "median %s of %d (min %d, max %d)" % (d["median"], d["of"], d["min"], d["max"]) for k, d in fam[first_n][v].items()} for v in VARIANTS}
    auc = {v: [p["auroc"] for p in res["variants"][v]["per_seed"]] for v in VARIANTS}
    boots = [paired_run_bootstrap(scores["snn"], scores[c], labels, groups, B=boot) for c in ("zero_rec", "reset_each")]
    shown, reasons = temporal_verdict(auc["snn"], [auc["zero_rec"], auc["reset_each"]], boots)
    res["temporal_memory"] = {"shown": shown, "reasons": reasons, "paired_bootstrap": {"vs_zero_rec": boots[0], "vs_reset_each": boots[1]},
                              "shuffled_vs_snn": paired_run_bootstrap(scores["snn"], scores["shuffled"], labels, groups, B=boot),
                              "rule": "snn must beat zero_rec AND reset_each by >= %.2f mean AUROC, paired run-level 95%% interval above 0, ahead in >= %d of %d seeds" % (MARGIN, MIN_SEEDS_AHEAD, len(seeds))}
    first = next(k for k in res["variants"]["snn"]["runs_detected"])
    vs = {}
    best_name = max(BASELINES, key=lambda b: res["baselines"][b]["auroc"])
    bb = paired_run_bootstrap(scores["snn"], scores[best_name], labels, groups, B=boot)
    snn20 = res["variants"]["snn"]["runs_detected"][first]["median"]
    inc20 = res["variants"]["snn"]["benign_incidents_per_day"][first]["median"]
    base20 = res["baselines"][best_name]["budgets"][first]
    ok, why = beats_baseline(auc["snn"], res["baselines"][best_name]["auroc"], bb, snn20, base20["runs_detected"], inc20, base20["benign_incidents_per_day"])
    res["vs_strongest_baseline"] = {"baseline": best_name, "beats": ok, "why": why, "paired_bootstrap": bb, "budget": first,
                                    "promotion": "NOT eligible whatever the numbers: one %s machine, no unseen-variant validation, no three-machine replication" % bh["platform"]}
    res["provenance"] = {"base_cache": {"file": os.path.basename(base_cache), "events_sha256": bh["events"]["sha256"], "capture_sha256": bh["capture"]["sha256"]},
                         "eval_cache": {"file": os.path.basename(eval_cache), "events_sha256": eh["events"]["sha256"], "capture_sha256": eh["capture"]["sha256"]},
                         "budgets": list(budgets), "baseline_split": split, "versions": RE._versions(), "peak_rss_mb": round(RE._rss_mb(), 1), "bootstrap_resamples": boot}
    return res


LIMITS = [
    "dev split only; one machine per run; platforms are never pooled; not a test result and not a claim of detection accuracy",
    "ten seeds change the random reservoir only; the windows, the split and the attacks are the same for every seed, so spread over seeds is not spread over machines or attack variants",
    "zero_rec removes recurrence but keeps the membrane leak between windows; reset_each is the control with no memory at all; shuffled changes the order inside each stretch of consecutive windows",
    "window-level AUROC is optimistic (windows of one run are correlated); the intervals resample whole runs",
    "the SNN input is the v5 vector including features with no source on the platform (constant zero); the standard deviation of such a column is 1e-6, which the clip at 6 contains",
    "on the Windows captures the earlier snn_eval used the same windows but a different code path; seed 7 there is the reproduction check, not a new result (no such check exists for other platforms)",
]


def _f(x, nd=3):
    return "n/a" if x is None else ("%.*f" % (nd, x))


def family_table(res):
    """One table per budget: rows are attack families, columns the SNN variants (median over seeds, min-max) and the two conventional baselines on the same input."""
    cols = list(VARIANTS) + list(BASELINES)
    L = []
    for n, row in res["per_family"].items():
        fams = sorted({k for c in cols if c in row for k in row[c]})
        L += ["", "Per attack family, budget %s alerts/day (runs detected; SNN variants: median over %d seeds (min-max); baselines: exact)" % (n, len(res["seeds"])),
              "  %-18s" % "family" + "".join("%-22s" % c for c in cols)]
        for f in fams:
            cells = []
            for c in cols:
                d = row.get(c, {}).get(f)
                cells.append("-" if d is None else ("%s/%d" % (_f(d["median"], 1).rstrip("0").rstrip("."), d["of"]) + (" (%d-%d)" % (d["min"], d["max"]) if d["min"] != d["max"] else "")))
            L.append("  %-18s" % f + "".join("%-22s" % x for x in cells))
        inc = []
        for v in VARIANTS:
            i_ = res["variants"][v]["benign_incidents_per_day"].get(n)
            inc.append("%s %s" % (v, _f(i_["median"], 0) if i_ else "-"))
        for b in BASELINES:
            r_ = res["baselines"][b]["budgets"].get(n)
            inc.append("%s %s" % (b, _f(r_["benign_incidents_per_day"], 0) if r_ else "-"))
        L.append("  benign incidents/day (dev benign): " + "; ".join(inc))
    return L


def render(res):
    L = ["E3: SNN temporal-memory controls and seed sweep (%s, %s); seeds %s" % (res["host"], res["platform"], res["seeds"]), ""]
    for v, d in res["variants"].items():
        a = d["auroc"]
        L.append("%-11s AUROC mean %s median %s min %s max %s | PR-AUC mean %s" % (v, _f(a["mean"]), _f(a["median"]), _f(a["min"]), _f(a["max"]), _f(d["pr_auc"]["mean"])))
        for n, r in d["runs_detected"].items():
            inc = d["benign_incidents_per_day"][n]
            L.append("    budget %-6s runs detected min/median/max %s/%s/%s of %s; benign incidents/day min/median/max %s/%s/%s" % (n, r["min"], r["median"], r["max"], res["variants"][v]["per_seed"][0]["budgets"][n]["runs"], _f(inc["min"], 0), _f(inc["median"], 0), _f(inc["max"], 0)))
    L.append("")
    for b, d in res["baselines"].items():
        ci = d.get("ranking_ci") or {}
        L.append("%-16s AUROC %s %s | PR-AUC %s" % (b, _f(d["auroc"]), ci.get("auroc_ci95", ""), _f(d["pr_auc"])))
        for n, r in d["budgets"].items():
            if r:
                L.append("    budget %-6s runs detected %s of %s; benign incidents/day %s; by behaviour %s" % (n, r["runs_detected"], r["runs"], _f(r["benign_incidents_per_day"], 0), r["by_behaviour"]))
    L += family_table(res)
    sd = res["variants"]["snn"]["per_seed"]
    ref = next((p for p in sd if res["earlier_snn_eval"] and p["seed"] == res["earlier_snn_eval"]["seed"]), None)
    if ref:
        got = {n: b["runs_detected"] for n, b in ref["budgets"].items() if b}
        L += ["", "Reproduction check (seed %s): this run %s; earlier snn_eval %s (%s)" % (ref["seed"], got, res["earlier_snn_eval"]["runs_detected"], res["earlier_snn_eval"]["note"])]
    tm = res["temporal_memory"]
    L += ["", "TEMPORAL MEMORY: %s" % ("SHOWN" if tm["shown"] else "NOT SHOWN"), "  rule: " + tm["rule"]] + ["  " + r for r in tm["reasons"]]
    L.append("  snn vs shuffled order: %s" % tm["shuffled_vs_snn"])
    vb = res["vs_strongest_baseline"]
    L += ["", "SNN vs strongest conventional baseline (%s): %s" % (vb["baseline"], "BEATS" if vb["beats"] else "DOES NOT BEAT"), "  " + vb["why"], "  " + vb["promotion"], "",
          "LIMITS:"] + ["  - " + x for x in res["limits"]] + ["provenance: %s" % res["provenance"]]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="E3 SNN controls and seed sweep (offline)")
    ap.add_argument("--base-cache", required=True)
    ap.add_argument("--eval-cache", required=True)
    ap.add_argument("--budgets", default="20,50,100,200")
    ap.add_argument("--split", default="blocks", choices=("halves", "blocks"))
    ap.add_argument("--boot", type=int, default=300)
    ap.add_argument("--json", default="")
    a = ap.parse_args(argv)
    try:
        out = run(os.path.expanduser(a.base_cache), os.path.expanduser(a.eval_cache), tuple(float(x) for x in a.budgets.split(",") if x), a.split, boot=a.boot)
    except RC.CacheError as e:
        print("snn_controls: " + str(e), file=sys.stderr)
        return 2
    print(render(out))
    if a.json:
        j = os.path.expanduser(a.json)
        if os.path.exists(j):
            print("snn_controls: %s exists: not overwritten" % j, file=sys.stderr)
            return 2
        with open(j, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
