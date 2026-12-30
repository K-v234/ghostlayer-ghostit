"""Research programme, part 5: E7/E8 FAILURE ANALYSIS. For each attack behaviour, say WHY it was missed: missing telemetry, a poor feature representation, a baseline that
does not cover the benign look-alikes, or a model limit. Offline and read-only on the window-feature caches (research_cache.py); changes no live code, threshold or model,
trains nothing that is kept, and never reads the held-out test captures (the cache loader refuses them).

  python3 -m model_pipeline.gie.failure_analysis --base-cache day.cache.jsonl --eval-cache dev.cache.jsonl [--json OUT]

LABELS ARE USED HERE ONLY TO DESCRIBE WINDOWS AFTERWARDS (what separates attack from benign). No score of any candidate depends on a label. The "supervised ceiling" below is a
DIAGNOSTIC (can any linear read of this input separate the family at all?), not a candidate and never a detector.

FIXED BEFORE THE FIRST RUN. Attribution rules, applied in this order to every behaviour; every rule is also evaluated independently and listed under "also":
  1 TELEMETRY       every signature feature of the behaviour is dark: non-zero (or observed) in under 10 % of that behaviour's attack windows.
  2 REPRESENTATION  a signature is present, but the best single feature (chosen on one half of the runs, scored on the other half, two-sided AUROC) is under 0.70
                    AND the supervised ceiling is under 0.75: nothing in this input separates the family.
  3 BASELINE        the best held-out feature separates the family from ALL benign windows (>= 0.70) but not from its benign look-alikes (< 0.60), OR 25 % or more of the
                    look-alike benign windows lie beyond the 99th percentile of the baseline's own calibration scores (benign work the baseline never saw).
  4 MODEL           the supervised ceiling is >= 0.75 but the unsupervised EWMA-Mahalanobis AUROC is at least 0.15 lower: the information is there, the scorer does not use it.
  5 UNRESOLVED      none of the above holds.
Tables are descriptive; with ~12 runs per family and one machine per platform nothing here is a statistical claim about detection accuracy.
The beacon table reads the cache's timer candidates (a program-to-destination pair with at least 8 connections in 600 s): pairs with fewer connections were not kept, so
a slow beacon's absence there is itself the finding (a 600 s horizon of 8 connections needs a period of about 75 s or less)."""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections import defaultdict

import numpy as np

from . import candidates as CD
from . import family_eval as F
from . import research_cache as RC
from .research_eval import _bootstrap_rank

SIGNATURES = {
    "beacon": ("network_conn_rate", "network_dst_diversity", "net_gap_cv"),
    "beacon_slow": ("network_conn_rate", "network_dst_diversity", "net_gap_cv"),
    "lolbin_chain": ("lolbin_access_ct", "exec_chain_ct", "proc_spawn_rate"),
    "shadow_copy_delete": ("shadow_delete_ct",),
    "bulk_file_modify": ("file_write_rate", "write_ext_diversity", "file_rename_rate", "rename_ext_unique_ct", "file_entropy_mean", "unique_file_ext_writes", "file_delete_rate"),
    "auth_bruteforce": ("auth_failure_rate",),
    "priv_misuse": ("privilege_escalation_ct",),
}
DARK = 0.10
REP_BEST, REP_CEIL = 0.70, 0.75
COV_SEP, COV_LOOK, COV_BEYOND = 0.70, 0.60, 0.25
MODEL_CEIL, MODEL_GAP = 0.75, 0.15
BEACON_CV = F.BEACON_CV
LDA_SHRINK = 0.5


def lookalikes():
    """{benign scenario id: set of attack behaviours it resembles} from the scenario catalogue (a human-written field of the catalogue, not learned)."""
    out = {}
    for s in F.catalogue()["scenarios"]:
        if s.get("label") == "benign":
            out[s["id"]] = {x.strip() for x in str(s.get("lookalike_of") or "").split(",") if x.strip()}
    return out


def columns(windows, v1_names, v5_names):
    """{'v1:name' / 'v5:name': float array}. v1 = highest value over the window's entities (NaN if the window has none: missing is not zero). v5 = whole host, NaN where unobserved."""
    cols = {}
    for j, n in enumerate(v1_names):
        cols["v1:" + n] = np.array([max((v[j] for v in w["v1"].values()), default=np.nan) for w in windows], dtype=float)
    for j, n in enumerate(v5_names):
        x = np.array([np.nan if (w["v5_host"]["x"][j] is None or not w["v5_host"]["m"][j]) else w["v5_host"]["x"][j] for w in windows], dtype=float)
        cols["v5:" + n] = x
    return cols


def auroc(x, y):
    """AUROC of x for y=1, NaN cells dropped; None if a class is missing. Ties get half credit (rank method)."""
    x, y = np.asarray(x, dtype=float), np.asarray(y, dtype=int)
    ok = ~np.isnan(x)
    x, y = x[ok], y[ok]
    n1, n0 = int(y.sum()), int((1 - y).sum())
    if n1 == 0 or n0 == 0:
        return None
    order = np.argsort(x, kind="mergesort")
    xs = x[order]
    ranks = np.empty(len(x))
    i = 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[j + 1] == xs[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return float((ranks[y == 1].sum() - n1 * (n1 + 1) / 2.0) / (n1 * n0))


def two_sided(a):
    return None if a is None else max(a, 1.0 - a)


def _split_runs(windows):
    """Alternate the runs (attack runs and benign periods, each in time order) into a SELECT half and a TEST half."""
    first = {}
    for w in windows:
        first.setdefault(w["run_id"], w["p_start"])
    order = sorted(first, key=lambda r: (first[r], str(r)))
    return {r: (i % 2) for i, r in enumerate(order)}


def signature_table(cols, att, ben, base_cols, names):
    out = {}
    for n in names:
        for pre in ("v1:", "v5:"):
            k = pre + n
            if k not in cols:
                continue
            def share(c, idx):
                v = c[idx]
                ok = ~np.isnan(v)
                return (round(float((v[ok] != 0).mean()), 4) if ok.any() else None, round(float(ok.mean()), 4) if len(v) else None)
            a_nz, a_obs = share(cols[k], att)
            b_nz, b_obs = share(cols[k], ben)
            base_nz, _ = share(base_cols[k], np.arange(len(base_cols[k])))
            v = cols[k][att]
            v = v[~np.isnan(v)]
            out[k] = {"attack_nonzero": a_nz, "attack_observed": a_obs, "benign_nonzero": b_nz, "baseline_nonzero": base_nz,
                      "attack_median": round(float(np.median(v)), 4) if len(v) else None}
    return out


def telemetry_dark(sig):
    vals = [(r["attack_nonzero"] if r["attack_nonzero"] is not None else 0.0) for r in sig.values()]
    return bool(vals) and all(v < DARK for v in vals)


def best_feature(cols, y, groups, split):
    """Choose the feature on the SELECT half of the runs, report its AUROC on the TEST half (and in-sample for reference)."""
    sel = np.array([split[g] == 0 for g in groups])
    best, rows = None, []
    for k, x in cols.items():
        a = two_sided(auroc(x[sel], y[sel]))
        if a is not None:
            rows.append((a, k))
    if not rows:
        return None
    rows.sort(reverse=True)
    a_sel, k = rows[0]
    x = cols[k]
    full = auroc(x, y)
    a_dir = auroc(x[sel], y[sel])
    up = a_dir is None or a_dir >= 0.5          # the direction is fixed on the SELECT half; a feature that flips on the other half is penalised, not rescued
    test = auroc(x[~sel], y[~sel])
    if test is not None and not up:
        test = 1.0 - test
    direction = "attack higher" if up else "attack lower"
    return {"feature": k, "select_auroc": round(a_sel, 4), "heldout_auroc": None if test is None else round(test, 4),
            "all_auroc": None if full is None else round(two_sided(full), 4), "direction": direction,
            "runner_up": [{"feature": kk, "select_auroc": round(aa, 4)} for aa, kk in rows[1:4]]}


def lda_ceiling(Z, y, groups):
    """Leave-one-group-out regularised LDA AUROC (diagnostic ceiling). Groups are whole runs / benign periods."""
    scores = np.full(len(y), np.nan)
    gs = np.array(groups, dtype=object)
    for g in sorted(set(groups), key=str):
        te = gs == g
        tr = ~te
        if y[tr].sum() == 0 or (1 - y[tr]).sum() == 0:
            continue
        m1, m0 = Z[tr][y[tr] == 1].mean(0), Z[tr][y[tr] == 0].mean(0)
        C = np.cov(Z[tr].T)
        C = np.atleast_2d(C)
        C = (1 - LDA_SHRINK) * C + LDA_SHRINK * np.eye(len(C)) * max(float(np.trace(C)) / len(C), 1e-6)
        w = np.linalg.solve(C, m1 - m0)
        scores[te] = Z[te] @ w
    return auroc(scores, y), scores


def beacon_table(att_w, ben_w, base_w):
    """Timer candidates (>= 8 connections in 600 s) per window, and how many are NEW relative to the baseline."""
    known = {(p, d) for w in base_w for p, d, n, cv in w["beacon"] if cv <= BEACON_CV}

    def row(ws):
        if not ws:
            return None
        any_c = new_c = 0
        ns, cvs = [], []
        for w in ws:
            c = [(p, d, n, cv) for p, d, n, cv in w["beacon"] if cv <= BEACON_CV]
            any_c += 1 if c else 0
            new_c += 1 if any((p, d) not in known for p, d, _, _ in c) else 0
            ns += [n for _, _, n, _ in c]
            cvs += [cv for _, _, _, cv in c]
        return {"windows": len(ws), "with_timer_candidate": round(any_c / len(ws), 4), "with_new_timer_candidate": round(new_c / len(ws), 4),
                "median_connections": float(np.median(ns)) if ns else None, "median_cv": round(float(np.median(cvs)), 4) if cvs else None}
    return {"attack": row(att_w), "benign": row(ben_w), "baseline_pairs_known": len(known)}


def analyse(base, eval_, split="blocks", boot=300):
    V1 = RC._v1_module()
    v1n, v5n = list(V1.BEHAVIORAL_FEATURES), list(F.NAMES)
    fit, cal = F.split_baseline(base, mode=split)
    look = lookalikes()
    mah, ewm = CD.MahalanobisV5(), CD.EwmaMahalanobisV5()
    mah.fit(fit, base)
    ewm.fit(fit, base)
    s_mah, s_ewm = np.array(mah.score_windows(eval_)), np.array(ewm.score_windows(eval_))
    p99_m = float(np.quantile(mah.score_windows(cal), 0.99))
    p99_e = float(np.quantile(ewm.score_windows(cal), 0.99))
    cols = columns(eval_, v1n, v5n)
    bcols = columns(base, v1n, v5n)
    inp = mah.inp
    Zall = inp.z(eval_)
    benign_idx = np.array([i for i, w in enumerate(eval_) if w["label"] == "benign"], dtype=int)
    split_all = _split_runs(eval_)
    behaviours = sorted({w["behaviour"] for w in eval_ if w["label"] == "malicious"})
    res = {"behaviours": {}, "benign_workloads": {}, "envelope": {"mahalanobis_p99_calibration": round(p99_m, 4), "ewma_mahalanobis_p99_calibration": round(p99_e, 4),
                                                                 "fit_windows": len(fit), "calibration_windows": len(cal)}}
    for B in behaviours:
        att = np.array([i for i, w in enumerate(eval_) if w["label"] == "malicious" and w["behaviour"] == B], dtype=int)
        present = {w["scenario_id"] for w in eval_ if w["label"] == "benign"}
        lk_ids = {sid for sid, bs in look.items() if B in bs and sid in present}
        lk = np.array([i for i in benign_idx if eval_[i]["scenario_id"] in lk_ids], dtype=int)
        idx = np.concatenate([att, benign_idx])
        y = np.array([1] * len(att) + [0] * len(benign_idx))
        groups = [eval_[i]["run_id"] for i in idx]
        sub = {k: v[idx] for k, v in cols.items()}
        sig = signature_table(cols, att, benign_idx, bcols, SIGNATURES.get(B, ()))
        best = best_feature(sub, y, groups, split_all)
        yl = np.array([1] * len(att) + [0] * len(lk))
        best_look = None
        if best and len(lk):
            x = cols[best["feature"]]
            a = auroc(np.concatenate([x[att], x[lk]]), yl)
            if a is not None:
                best_look = round(a if best["direction"] == "attack higher" else 1 - a, 4)
        ceil, _ = lda_ceiling(Zall[idx], y, groups)
        un_ewm = auroc(s_ewm[idx], y)
        un_mah = auroc(s_mah[idx], y)
        un_look = auroc(np.concatenate([s_ewm[att], s_ewm[lk]]), yl) if len(lk) else None
        ci = _bootstrap_rank(list(s_ewm[idx]), list(y == 1), [(eval_[i]["run_id"], eval_[i]["p_start"]) for i in idx], boot) if boot else None
        beyond_lk = float((s_mah[lk] > p99_m).mean()) if len(lk) else None
        beyond_lk_e = float((s_ewm[lk] > p99_e).mean()) if len(lk) else None
        inside = float((s_mah[att] <= p99_m).mean())
        r = {"attack_windows": int(len(att)), "attack_runs": len({eval_[i]["run_id"] for i in att}), "lookalike_scenarios": sorted(lk_ids), "lookalike_windows": int(len(lk)),
             "signature": sig, "best_feature": best, "best_feature_vs_lookalikes": best_look,
             "supervised_ceiling_auroc": None if ceil is None else round(ceil, 4),
             "ewma_mahalanobis_auroc": None if un_ewm is None else round(un_ewm, 4), "ewma_mahalanobis_auroc_ci95": (ci or {}).get("auroc_ci95"),
             "mahalanobis_auroc": None if un_mah is None else round(un_mah, 4),
             "ewma_mahalanobis_vs_lookalikes_auroc": None if un_look is None else round(un_look, 4),
             "attack_windows_inside_baseline_envelope": round(inside, 4),
             "lookalike_windows_beyond_envelope": {"mahalanobis": None if beyond_lk is None else round(beyond_lk, 4), "ewma_mahalanobis": None if beyond_lk_e is None else round(beyond_lk_e, 4)}}
        if B.startswith("beacon"):
            r["timer_candidates"] = beacon_table([eval_[i] for i in att], [eval_[i] for i in benign_idx], base)
            r["timer_candidates_lookalikes"] = beacon_table([eval_[i] for i in att], [eval_[i] for i in lk], base)["benign"] if len(lk) else None
        r["verdict"] = attribute(r)
        res["behaviours"][B] = r
    for sid in sorted({eval_[i]["scenario_id"] for i in benign_idx}):
        ii = np.array([i for i in benign_idx if eval_[i]["scenario_id"] == sid], dtype=int)
        res["benign_workloads"][sid] = {"windows": int(len(ii)), "resembles": sorted(look.get(sid, ())),
                                        "beyond_envelope_mahalanobis": round(float((s_mah[ii] > p99_m).mean()), 4),
                                        "beyond_envelope_ewma_mahalanobis": round(float((s_ewm[ii] > p99_e).mean()), 4),
                                        "median_ewma_mahalanobis_score": round(float(np.median(s_ewm[ii])), 4)}
    res["imputed_v5_cells"] = "%d of %d (unobserved, set to the fit median)" % (getattr(inp, "imputed_cells", 0), getattr(inp, "total_cells", 0))
    return res


def attribute(r):
    """Apply the fixed rules. -> {primary, also, evidence}"""
    best, ceil, ew = r["best_feature"], r["supervised_ceiling_auroc"], r["ewma_mahalanobis_auroc"]
    held = best["heldout_auroc"] if best else None
    hits, ev = {}, {}
    hits["TELEMETRY"] = telemetry_dark(r["signature"]) if r["signature"] else False
    ev["TELEMETRY"] = "signature features non-zero in attack windows: " + ", ".join("%s %s" % (k, v["attack_nonzero"]) for k, v in r["signature"].items())
    hits["REPRESENTATION"] = (not hits["TELEMETRY"]) and held is not None and held < REP_BEST and (ceil is None or ceil < REP_CEIL)
    ev["REPRESENTATION"] = "best single feature on held-out runs %s (%s), supervised ceiling %s" % (held, best["feature"] if best else None, ceil)
    sep_all = held is not None and held >= COV_SEP
    sep_look = r["best_feature_vs_lookalikes"]
    beyond = (r["lookalike_windows_beyond_envelope"] or {}).get("mahalanobis")
    hits["BASELINE"] = bool((sep_all and sep_look is not None and sep_look < COV_LOOK) or (beyond is not None and beyond >= COV_BEYOND))
    ev["BASELINE"] = "best feature vs all benign %s, vs look-alikes %s; look-alike windows beyond the baseline's 99th percentile %s" % (held, sep_look, beyond)
    hits["MODEL"] = bool(ceil is not None and ceil >= MODEL_CEIL and ew is not None and ceil - ew >= MODEL_GAP)
    ev["MODEL"] = "supervised ceiling %s vs EWMA-Mahalanobis %s" % (ceil, ew)
    order = ["TELEMETRY", "REPRESENTATION", "BASELINE", "MODEL"]
    primary = next((k for k in order if hits[k]), "UNRESOLVED")
    return {"primary": primary, "also": [k for k in order if hits[k] and k != primary], "evidence": ev}


def render(res, bh, eh):
    L = ["FAILURE ANALYSIS (E7/E8) -- %s, platform %s; dev split, one machine, not a test result" % (bh["host"], bh["platform"]), "",
         "baseline cache %s (events sha256 %s...), eval cache %s (events sha256 %s...)" % (bh["git_sha"][:10] if bh.get("git_sha") else "?", bh["events"]["sha256"][:12], eh["git_sha"][:10] if eh.get("git_sha") else "?", eh["events"]["sha256"][:12]),
         "envelope (99th percentile of the baseline's calibration scores): Mahalanobis %.3f, EWMA-Mahalanobis %.3f; fit %d / calibration %d windows; imputed %s" % (
             res["envelope"]["mahalanobis_p99_calibration"], res["envelope"]["ewma_mahalanobis_p99_calibration"], res["envelope"]["fit_windows"], res["envelope"]["calibration_windows"], res["imputed_v5_cells"]), ""]
    for B, r in res["behaviours"].items():
        v = r["verdict"]
        L.append("== %s: %d attack windows in %d runs; look-alike benign scenarios %s (%d windows)" % (B, r["attack_windows"], r["attack_runs"], ", ".join(r["lookalike_scenarios"]) or "none", r["lookalike_windows"]))
        L.append("   PRIMARY CAUSE: %s%s" % (v["primary"], ("   (also: " + ", ".join(v["also"]) + ")") if v["also"] else ""))
        for k in ("TELEMETRY", "REPRESENTATION", "BASELINE", "MODEL"):
            L.append("   %-15s %s" % (k, v["evidence"][k]))
        L.append("   signature features: non-zero share in attack / benign / baseline windows, attack median")
        for k, s in r["signature"].items():
            L.append("     %-30s %6s / %6s / %6s   median %s" % (k, s["attack_nonzero"], s["benign_nonzero"], s["baseline_nonzero"], s["attack_median"]))
        b = r["best_feature"]
        if b:
            L.append("   best single feature %s (%s): chosen on one half of the runs %.3f, held-out half %s, all windows %s; vs look-alikes only %s" % (
                b["feature"], b["direction"], b["select_auroc"], b["heldout_auroc"], b["all_auroc"], r["best_feature_vs_lookalikes"]))
        L.append("   AUROC vs all benign: EWMA-Mahalanobis %s (95%% run-level CI %s), Mahalanobis %s, supervised ceiling %s; EWMA-Mahalanobis vs look-alikes only %s" % (
            r["ewma_mahalanobis_auroc"], r["ewma_mahalanobis_auroc_ci95"], r["mahalanobis_auroc"], r["supervised_ceiling_auroc"], r["ewma_mahalanobis_vs_lookalikes_auroc"]))
        L.append("   attack windows inside the baseline envelope: %.1f%%; look-alike windows beyond it: %s" % (100 * r["attack_windows_inside_baseline_envelope"], r["lookalike_windows_beyond_envelope"]))
        if "timer_candidates" in r:
            t = r["timer_candidates"]
            L.append("   timer candidates (>=8 connections in 600 s, gap cv <= %.1f): attack %s | all benign %s | look-alikes %s | baseline pairs known %d" % (BEACON_CV, t["attack"], t["benign"], r["timer_candidates_lookalikes"], t["baseline_pairs_known"]))
        L.append("")
    L.append("BENIGN WORKLOADS (share of windows beyond the baseline envelope; a benign workload the baseline never saw)")
    for sid, w in res["benign_workloads"].items():
        L.append("   %-30s %4d windows  resembles %-34s Mahalanobis %5.1f%%  EWMA %5.1f%%  median EWMA score %.2f" % (
            sid, w["windows"], ",".join(w["resembles"]) or "-", 100 * w["beyond_envelope_mahalanobis"], 100 * w["beyond_envelope_ewma_mahalanobis"], w["median_ewma_mahalanobis_score"]))
    L += ["", "LIMITS",
          "  dev split only, one machine per platform, attacks are our own scripts (about 3 rounds per variant); labels describe windows afterwards and never feed a score",
          "  the supervised ceiling and the best-feature search use labels by design (diagnostic only); the feature is chosen on half of the runs and judged on the other half",
          "  with so few runs every interval is wide; the causes are evidence for where to look next, not proof",
          "  the primary cause follows fixed rules (see the module header); 'also' lists every other rule that holds"]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base-cache", required=True)
    ap.add_argument("--eval-cache", required=True)
    ap.add_argument("--split", default="blocks", choices=("halves", "blocks"))
    ap.add_argument("--boot", type=int, default=300)
    ap.add_argument("--json", default="")
    a = ap.parse_args(argv)
    try:
        bh, bw = RC.load(os.path.expanduser(a.base_cache))
        eh, ew = RC.load(os.path.expanduser(a.eval_cache))
        from .research_eval import _check_pair
        _check_pair(bh, eh)
        res = analyse(bw, ew, a.split, a.boot)
    except (RC.CacheError, F.C.CaptureError) as e:
        print("failure_analysis: " + str(e), file=sys.stderr)
        return 2
    print(render(res, bh, eh))
    if a.json:
        out = os.path.expanduser(a.json)
        if os.path.exists(out):
            print("failure_analysis: %s exists: not overwritten" % out, file=sys.stderr)
            return 2
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
