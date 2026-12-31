"""Tables over the recorder's rows and the cached windows (all offline, one platform at a time)."""
from __future__ import annotations

import math
from collections import defaultdict

import numpy as np

from . import aggregators as AG
from . import stats as S


def _lab(w):
    return "attack" if w["label"] == "malicious" else ("benign" if w["label"] == "benign" else "other")


def group_of(w):
    return (w["run_id"], w["p_start"])


def availability(windows, names):
    """Per v1 feature, straight from the cached vectors: share of entity-vectors where the cell is observed, and where it is non-zero. A feature that is zero in every
    vector is listed (it cannot see anything on this platform in this capture). Missing is reported as missing, never as zero."""
    n = len(names)
    seen, nz, tot = [0] * n, [0] * n, 0
    for w in windows:
        for vec in w["v1"].values():
            tot += 1
            for i, x in enumerate(vec):
                if x is None or (isinstance(x, float) and math.isnan(x)):
                    continue
                seen[i] += 1
                nz[i] += 1 if x != 0 else 0
    out = {}
    for i, f in enumerate(names):
        out[f] = {"observed_share": round(seen[i] / tot, 4) if tot else None, "nonzero_share": round(nz[i] / tot, 4) if tot else None, "zero_in_every_vector": bool(tot and nz[i] == 0)}
    return {"entity_vectors": tot, "features": out, "zero_in_every_vector": [f for f in names if out[f]["zero_in_every_vector"]]}


def feature_tables(rec, windows, boot=500):
    """Per feature: contribution a_f = min(z/3,1) among warmed observed entity-rows, attack windows versus benign windows; single-feature run-level AUROC where the window
    value is the highest a_f over its entities. Entity rows of an attack window include every entity in the window (window-level label, as every eval in this programme)."""
    names = rec.names
    rows = {"benign": defaultdict(list), "attack": defaultdict(list)}
    wscore = {f: [] for f in names}
    labels, groups = [], []
    pv = {"benign": np.zeros(len(names)), "attack": np.zeros(len(names))}
    nrows = {"benign": 0, "attack": 0}
    for w in windows:
        c = _lab(w)
        if c == "other":
            continue
        ent_rows = rec.detail.get(id(w), [])
        labels.append(c == "attack"), groups.append(group_of(w))
        best = {f: float("nan") for f in names}
        for r in ent_rows:
            nrows[c] += 1
            for i, f in enumerate(names):
                pv[c][i] += r["pop_violation"][i]
                if r["warm"][i] and r["observed"][i]:
                    a = AG.a_of(r["z"][i])
                    rows[c][f].append(a)
                    if math.isnan(best[f]) or a > best[f]:
                        best[f] = a
        for f in names:
            wscore[f].append(best[f])
    out = {}
    for i, f in enumerate(names):
        e = {}
        for c in ("benign", "attack"):
            v = rows[c][f]
            e[c] = {"warm_observed_rows": len(v), "median": round(float(np.median(v)), 4) if v else None, "p95": round(float(np.quantile(v, 0.95)), 4) if v else None,
                    "share_at_cap_1.0": round(sum(1 for x in v if x >= 1.0) / len(v), 4) if v else None,
                    "population_violation_per_row": round(float(pv[c][i] / nrows[c]), 4) if nrows[c] else None}
        e["single_feature_run_auroc"] = S.run_bootstrap(wscore[f], labels, groups, boot, 0)
        e["unscorable_windows"] = int(sum(1 for x in wscore[f] if math.isnan(x)))
        out[f] = e
    return out


def distributions(rec, base_windows, windows):
    out = {}
    for name in ("live_entity", "live_population", "live_final", "masked", "max_z", "top3"):
        d = {"baseline_windows": S.quantiles([rec.win[id(w)][name] for w in base_windows if id(w) in rec.win])}
        for c in ("benign", "attack"):
            d["eval_" + c] = S.quantiles([rec.win[id(w)][name] for w in windows if _lab(w) == c and id(w) in rec.win])
        d["unscorable_windows"] = {c: int(sum(1 for w in windows if _lab(w) == c and math.isnan(rec.win[id(w)][name]))) for c in ("benign", "attack")}
        fam = defaultdict(list)
        for w in windows:
            if _lab(w) == "attack":
                fam[w["family"]].append(rec.win[id(w)][name])
        d["attack_by_family"] = {k: S.quantiles(v) for k, v in sorted(fam.items())}
        out[name] = d
    return out


def by_family(scores, windows, boot=500):
    """Window AUROC per attack family against ALL eval benign windows, with a run-level interval. Small n (Linux 4 runs per family): intervals are wide."""
    out = {}
    fams = sorted({w["family"] for w in windows if _lab(w) == "attack"})
    for fam in fams:
        idx = [i for i, w in enumerate(windows) if _lab(w) == "benign" or (_lab(w) == "attack" and w["family"] == fam)]
        sc = [scores[i] for i in idx]
        lab = [_lab(windows[i]) == "attack" for i in idx]
        grp = [group_of(windows[i]) for i in idx]
        runs = len({g for g, l in zip(grp, lab) if l})
        out[fam] = dict(S.run_bootstrap(sc, lab, grp, boot, 0), attack_runs=runs, unscorable_attack_windows=int(sum(1 for s, l in zip(sc, lab) if l and math.isnan(s))))
    return out


def feature_independence(rec, windows, top=8):
    """Rank correlation between features on BENIGN eval entity-rows (warmed and observed in both). No combination across scorers is performed in M4.1d; this only states
    how dependent the features that the three aggregates combine are."""
    names = rec.names
    cols = {f: [] for f in names}
    for w in windows:
        if _lab(w) != "benign":
            continue
        for r in rec.detail.get(id(w), []):
            for i, f in enumerate(names):
                cols[f].append(AG.a_of(r["z"][i]) if (r["warm"][i] and r["observed"][i]) else float("nan"))
    pairs = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            rho = S.spearman(cols[names[i]], cols[names[j]])
            if rho is not None:
                pairs.append((abs(rho), rho, names[i], names[j]))
    pairs.sort(reverse=True)
    return {"pairs_with_defined_correlation": len(pairs), "abs_rho_ge_0.8": sum(1 for p in pairs if p[0] >= 0.8),
            "strongest": [{"a": a, "b": b, "rho": rho} for _, rho, a, b in pairs[:top]],
            "note": "Spearman on benign eval entity-rows; no combination across scorers is made in M4.1d; zero-variance features have no defined correlation"}


def round_over_round(rec, windows):
    """Real captures: per attack scenario, the highest live-entity and masked score of each run, ordered by start time (round 1, 2, 3). A fall across rounds is CONSISTENT WITH
    the baseline absorbing a repeated attack; it is not proof (other drift moves the same way). Learn gate share: attack windows whose highest live final score is below 0.65."""
    runs = defaultdict(dict)
    for w in windows:
        if _lab(w) != "attack":
            continue
        k = (w["scenario_id"], w["run_id"], w["p_start"])
        d = runs[k]
        for n in ("live_entity", "masked"):
            v = rec.win[id(w)][n]
            if not (isinstance(v, float) and math.isnan(v)):
                d[n] = max(d.get(n, -1.0), v)
    per_sc = defaultdict(list)
    for (sid, rid, ps), d in sorted(runs.items(), key=lambda kv: kv[0][2]):
        per_sc[sid].append(d)
    rows, fall = {}, {"live_entity": 0, "masked": 0}
    comparable = {"live_entity": 0, "masked": 0}
    for sid, lst in sorted(per_sc.items()):
        rows[sid] = {n: [round(x[n], 4) if n in x else None for x in lst] for n in ("live_entity", "masked")}
        for n in fall:
            vals = [x[n] for x in lst if n in x]
            if len(vals) >= 2:
                comparable[n] += 1
                fall[n] += 1 if vals[-1] < vals[0] else 0
    atk = [w for w in windows if _lab(w) == "attack"]
    learned = sum(1 for w in atk if rec.win[id(w)]["live_final"] < 0.65)
    return {"per_scenario_run_max_by_round": rows, "scenarios_comparable": comparable, "scenarios_where_last_round_below_first": fall,
            "attack_windows": len(atk), "attack_windows_below_live_alert_learned_by_baseline": learned,
            "note": "real captures; a fall across rounds is consistent with absorption, not proof; 3 rounds per scenario"}


def cold_start(rec, windows):
    """Share of entities in a window that have no warmed feature at all (a new or renamed program starts here)."""
    out = {}
    for c in ("benign", "attack"):
        new = tot = 0
        for w in windows:
            if _lab(w) == c:
                a, b = rec.new_entity_rows[id(w)]
                new, tot = new + a, tot + b
        out[c] = {"entities": tot, "cold_start": new, "share": round(new / tot, 4) if tot else None}
    return out
