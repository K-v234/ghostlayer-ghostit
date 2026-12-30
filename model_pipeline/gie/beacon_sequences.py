"""Research programme, part 6 (experiment C): does TEMPORAL information help beacon detection? Event level, using the real connection inter-arrival times.
Offline and read-only: it reads an exported events file and its capture log, writes ONE new episode cache, and changes no live code, model, threshold, Windows agent or SNN.

  python3 -m model_pipeline.gie.beacon_sequences build --role baseline --host H --events E --capture C --platform P --out base.flowseq.jsonl
  python3 -m model_pipeline.gie.beacon_sequences build --role eval     --host H --events E --capture C --platform P --out eval.flowseq.jsonl
  python3 -m model_pipeline.gie.beacon_sequences run --base base.flowseq.jsonl --eval eval.flowseq.jsonl [--json OUT]

EPISODE = the connections of one program (as the flow code names it: program plus the start of its command line) to one destination inside ONE declared period, split
where two connections are more than 120 s apart. Its data are the connection times (agent clock when every event has it, else wall clock) and nothing else. A run's
episodes are 'attack' only when the connecting process is in the runner's process tree (the same Tree family_eval uses, afterwards, to describe windows); connections of
other processes during a malicious run are 'ambient' and are never scored. Labels are read only to describe an episode afterwards; no scorer sees one.

WHAT IS COMPARED (identical episodes, identical baseline split, identical prefix lengths, no label in any score):
  non-temporal   novel_pair        1 if the (program, destination) was never seen in the baseline, else 0
                 gap_mahalanobis   Mahalanobis distance of the latest connection's gap features (no state carried between connections)
  periodicity    cv_regularity     minus the coefficient of variation of the gaps seen so far (a regular timer scores high)
  statistics     band_share        share of gaps within 25 % of the median gap
  temporal       ewma_gap_mahalanobis   residual of the gap features against an EWMA over the episode, then Mahalanobis (alpha 0.3)
  SNN            snn, zero_rec, reset_each, shuffled_gaps: the E3 reservoir (fixed random, no training; seeds 7 11 13 17 19 23 29 31 37 41) stepped once per connection
                 with the gap features; readout = log1p spike counts, PCA 16, Mahalanobis, fitted on the baseline FIT episodes only.
  The gap features of connection i are standardised with the baseline fit gaps: ln g_i, ln g_(i-1) (g_0 = g_1) and |ln g_i - ln g_(i-1)|, g floored at 1 ms.
  A scorer sees the first n connections of an episode, n in 4, 6, 8, 12, 16: an episode with fewer connections cannot be scored at that n (it is listed, never counted
  as benign or as detected).

FIXED BEFORE THE FIRST RUN. Temporal information is SHOWN only if, at some n >= 8, the best of {cv_regularity, band_share, ewma_gap_mahalanobis, SNN mean over seeds}
beats the best of {novel_pair, gap_mahalanobis} by >= 0.03 AUROC with a paired run-level 95 % interval above 0. The SNN uses temporal memory only under the E3 rule against
zero_rec and reset_each (>= 0.03 mean AUROC, paired interval above 0, ahead in >= 8 of 10 seeds). The SNN beats the periodicity statistics only if its mean AUROC is
>= 0.03 above the better of cv_regularity and band_share with a paired interval above 0. Threshold rule for the recall rows: the largest score of the baseline's
calibration episodes (a normal day raises no alert); no calibration episode at that n means no recall is reported."""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections import defaultdict

import numpy as np

from . import capture as C
from . import family_eval as F
from . import research_cache as RC
from . import research_eval as RE
from . import snn_controls as SC

SCHEMA = "ghost.flowseq.v1"
GAP_SPLIT_S = 120.0
MIN_CONN = 3
PREFIXES = (4, 6, 8, 12, 16)
SEEDS = SC.SEEDS
BLOCK_S = 80 * F.WINDOW_S
MARGIN = 0.03
STD_FLOOR = 0.1
SHRINK = 0.9
ALPHA = 0.3
NSTEP_MIN = 40
NONTEMPORAL = ("novel_pair", "gap_mahalanobis")
PERIODICITY = ("cv_regularity", "band_share")


# ------------------------------------------------------------------ extraction
def extract(events_path, capture_path, host, platform, role):
    """-> (header, episodes). Reads each event once, in order; memory grows with the number of open episodes only."""
    per_all = F._periods(capture_path, host)
    bad = sorted({p["scenario_id"] for p in per_all if p["kind"] == "run" and F.meta(p["scenario_id"], p.get("platform") or platform)[2] not in RC.SPLITS_ALLOWED + ("all",)})
    if bad:
        raise RC.CacheError("this capture declares scenarios outside the allowed split (%s): refused, the held-out test scenarios are never read" % ", ".join(bad[:5]))
    if role not in ("baseline", "eval"):
        raise RC.CacheError("role must be baseline or eval")
    per = [p for p in per_all if p["label"] == "benign"] if role == "baseline" else per_all
    if not per:
        raise RC.CacheError("no period to read")
    t0, t1 = F._span(per)
    root = next((p["pid"] for p in per_all if p.get("pid")), None)
    tree = F.Tree(root) if role == "eval" else None
    V2 = F.V2
    pidcomm, pidsig, open_, done, stats = {}, {}, {}, [], {"connect_events": 0, "no_agent_time": 0, "outside_period": 0, "ambient": 0, "coalesced_events": 0}

    def close(key):
        ep = open_.pop(key)
        if len(ep["wall"]) >= MIN_CONN:
            ag = ep["agent"]
            clock = "agent" if all(a is not None for a in ag) else "wall"
            ts = ag if clock == "agent" else ep["wall"]
            order = sorted(range(len(ts)), key=lambda i: ts[i])
            tt = [ts[i] for i in order]
            done.append({"run_id": ep["p"]["run_id"], "scenario_id": ep["p"]["scenario_id"], "p_start": ep["p"]["start"], "p_end": ep["p"]["end"], "label": ep["p"]["label"],
                         "kind": ep["kind"], "prog": key[1], "dest": key[2], "n": len(tt), "clock": clock, "t": [round(x - tt[0], 4) for x in tt], "wall_start": round(min(ep["wall"]), 3),
                         "coalesced": ep["coalesced"], "interpreter": F.meta(ep["p"]["scenario_id"], ep["p"].get("platform") or platform)[0],
                         "behaviour": F.meta(ep["p"]["scenario_id"], ep["p"].get("platform") or platform)[1]})

    for e in F.iter_events(events_path, host):
        pid, comm = F._int(e.get("pid")), F.family_of(e)
        if comm.startswith(F.OWN_PREFIX):
            continue
        inside = tree.member(e) if tree is not None else False
        if pid and comm != "?":
            pidcomm[pid] = comm
            if len(pidcomm) > 500000:
                pidcomm.clear()
        kind = V2.EVENT_MAP.get(e.get("type") or e.get("event_type") or "")
        if pid and kind == "exec" and e.get("args"):
            pidsig[pid] = F._sig(e.get("args"))
            if len(pidsig) > 500000:
                pidsig.clear()
        if kind != "connect":
            continue
        stats["connect_events"] += 1
        sec = e["ts"]
        p, why = C._label(sec, sec, per)
        if p is None or why != "labelled":
            stats["outside_period"] += 1
            continue
        d = F._dest(e)
        if not d:
            continue
        a = V2._agent_seconds(e)
        if a is None:
            stats["no_agent_time"] += 1
        c_ = e.get("coalesced")
        co = int(c_) if isinstance(c_, (int, float)) and not isinstance(c_, bool) and c_ > 1 else 1
        stats["coalesced_events"] += 1 if co > 1 else 0
        k = "attack" if (p["label"] == "malicious" and inside) else ("ambient" if p["label"] == "malicious" else ("benign" if p["kind"] == "run" else "baseline"))
        if k == "ambient":
            stats["ambient"] += 1
            continue
        prog = comm + ("|" + pidsig[pid] if pid in pidsig else "")
        key = (p["run_id"], prog, d, k)
        ep = open_.get(key)
        if ep is not None and sec - ep["wall"][-1] > GAP_SPLIT_S:
            close(key)
            ep = None
        if ep is None:
            ep = open_[key] = {"p": p, "kind": k, "wall": [], "agent": [], "coalesced": 0}
        ep["wall"].append(sec)
        ep["agent"].append(a)
        ep["coalesced"] += co - 1
    for key in list(open_):
        close(key)
    done.sort(key=lambda x: (x["wall_start"], x["prog"], x["dest"]))
    header = {"schema": SCHEMA, "role": role, "host": host, "platform": platform, "t0": t0, "t1": t1, "events": RC._file_info(events_path), "capture": RC._file_info(capture_path),
              "git_sha": RC._git_sha(), "gap_split_s": GAP_SPLIT_S, "min_connections": MIN_CONN, "stats": stats, "n_episodes": len(done),
              "counts": {k: sum(1 for x in done if x["kind"] == k) for k in ("attack", "benign", "baseline")},
              "note": "episodes of one program and destination inside one declared period; labels describe episodes afterwards and never feed a score"}
    return header, done


def build(events_path, capture_path, host, platform, role, out_path, force=False):
    if os.path.abspath(out_path) in (os.path.abspath(events_path), os.path.abspath(capture_path)):
        raise RC.CacheError("the output path is a source file")
    if os.path.exists(out_path) and not force:
        raise RC.CacheError("%s exists: previous evidence is not overwritten" % out_path)
    header, eps = extract(events_path, capture_path, host, platform, role)
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(header, sort_keys=True) + "\n")
        for x in eps:
            fh.write(json.dumps(x, sort_keys=True) + "\n")
    os.replace(tmp, out_path)
    return header


def load(path):
    with open(path, encoding="utf-8") as fh:
        lines = [x for x in fh.read().split("\n") if x.strip()]
    if not lines:
        raise RC.CacheError("empty cache %s" % path)
    h = json.loads(lines[0])
    if h.get("schema") != SCHEMA:
        raise RC.CacheError("cache schema %r, expected %s" % (h.get("schema"), SCHEMA))
    eps = [json.loads(x) for x in lines[1:]]
    if len(eps) != h["n_episodes"]:
        raise RC.CacheError("cache has %d episodes, header says %d" % (len(eps), h["n_episodes"]))
    return h, eps


# ------------------------------------------------------------------ features and scorers
MAXN = max(PREFIXES)


def gaps(ep, n=MAXN):
    """Gaps of the first n connections (never more than the longest prefix: no model sees, or is fitted on, the later part of a long flow)."""
    t = ep["t"][:n]
    return np.maximum(np.diff(np.array(t, dtype=float)), 1e-3)


def step_features(g):
    """One row per gap g_i (i = 1 .. n-1): ln g_i, ln g_(i-1) (g_0 = g_1), |ln g_i - ln g_(i-1)|."""
    lg = np.log(g)
    prev = np.concatenate([lg[:1], lg[:-1]]) if len(lg) else lg
    return np.stack([lg, prev, np.abs(lg - prev)], axis=1) if len(lg) else np.zeros((0, 3))


class GapStats:
    def fit(self, eps):
        X = np.concatenate([step_features(gaps(e)) for e in eps]) if eps else np.zeros((0, 3))
        if len(X) < NSTEP_MIN:
            raise RC.CacheError("BLOCKED: only %d baseline gap steps in the fit blocks (need %d): the baseline holds too few repeated connections to fit a sequence model" % (len(X), NSTEP_MIN))
        self.mu, self.sd = X.mean(0), np.maximum(X.std(0), STD_FLOOR)
        return self

    def z(self, X):
        return (X - self.mu) / self.sd


def _prec(Z):
    C_ = np.atleast_2d(np.cov(Z.T))
    return np.linalg.inv(SHRINK * C_ + (1 - SHRINK) * np.eye(len(C_)))


def _md(Z, P):
    return np.sqrt(np.maximum(np.einsum("ij,jk,ik->i", Z, P, Z), 0.0))


class GapMahalanobis:
    name = "gap_mahalanobis"

    def fit(self, eps, gs):
        self.gs = gs
        self.P = _prec(gs.z(np.concatenate([step_features(gaps(e)) for e in eps])))
        return self

    def step_scores(self, ep):
        return _md(self.gs.z(step_features(gaps(ep))), self.P)


class EwmaGapMahalanobis:
    name = "ewma_gap_mahalanobis"

    def _resid(self, Z):
        out, e = np.zeros_like(Z), None
        for i, z in enumerate(Z):
            e = z.copy() if e is None else e
            out[i] = z - e
            e = ALPHA * z + (1 - ALPHA) * e
        return out

    def fit(self, eps, gs):
        self.gs = gs
        self.P = _prec(np.concatenate([self._resid(gs.z(step_features(gaps(e)))) for e in eps]))
        return self

    def step_scores(self, ep):
        return _md(self._resid(self.gs.z(step_features(gaps(ep)))), self.P)


class SnnGap:
    """E3's reservoir stepped once per connection. variant: snn | zero_rec | reset_each | shuffled_gaps. Fixed random weights, no label, fitted on baseline fit episodes only."""

    def __init__(self, variant, seed, k=16):
        from snn.lif import Reservoir
        self.name, self.variant, self.seed, self.k = variant, variant, seed, k
        self.res = Reservoir(3, 256, seed)
        if variant == "zero_rec":
            self.res.W = np.zeros_like(self.res.W)

    def _states(self, ep):
        g = gaps(ep)
        if self.variant == "shuffled_gaps":
            g = np.random.default_rng(self.seed * 1000003 + ep["n"] + int(ep["wall_start"])).permutation(g)
        Z = self.gs.z(step_features(g))
        self.res.reset()
        out = []
        for z in Z:
            if self.variant == "reset_each":
                self.res.reset()
            out.append(self.res.step(z))
        return np.log1p(np.array(out)) if out else np.zeros((0, 256))

    def fit(self, eps, gs):
        self.gs = gs
        S = np.concatenate([self._states(e) for e in eps])
        self.mean = S.mean(0)
        _, sv, Vt = np.linalg.svd(S - self.mean, full_matrices=False)
        self.comp = Vt[: self.k]
        self.var = (sv[: self.k] ** 2) / max(len(S) - 1, 1) + 1e-6
        return self

    def step_scores(self, ep):
        P = (self._states(ep) - self.mean) @ self.comp.T
        return np.sqrt(np.sum(P * P / self.var, axis=1))


def cv_regularity(g):
    return -float(np.std(g) / np.mean(g)) if len(g) else float("nan")


def band_share(g):
    m = float(np.median(g))
    return float(np.mean(np.abs(g - m) <= 0.25 * m)) if len(g) else float("nan")


# ------------------------------------------------------------------ evaluation
def split_baseline(eps, t0=None):
    """Alternating 20-minute blocks by episode start (the window experiments' rule): even blocks fit, odd blocks calibrate."""
    t0 = min(e["p_start"] for e in eps) if t0 is None else t0
    fit, cal = [], []
    for e in eps:
        (fit if int((e["wall_start"] - t0) // BLOCK_S) % 2 == 0 else cal).append(e)
    return fit, cal


def prefix_scores(step_fn, eps, n):
    """Score at prefix n = the model's step score after the n-th connection (n-1 gaps); NaN where the episode has fewer connections."""
    out = []
    for e in eps:
        if e["n"] < n:
            out.append(float("nan"))
            continue
        s = step_fn(e)
        out.append(float(s[n - 2]) if len(s) >= n - 1 else float("nan"))
    return out


def run(base_path, eval_path, seeds=SEEDS, boot=300, prefixes=PREFIXES):
    bh, base = load(base_path)
    eh, ev = load(eval_path)
    if (bh["role"], eh["role"]) != ("baseline", "eval") or (bh["host"], bh["platform"]) != (eh["host"], eh["platform"]):
        raise RC.CacheError("need a baseline cache and an evaluation cache of one host and platform (platforms are never pooled)")
    if bh["events"]["sha256"] == eh["events"]["sha256"]:
        raise RC.CacheError("the baseline and the evaluation cache come from the same events file")
    fit, cal = split_baseline(base)
    known = {(e["prog"], e["dest"]) for e in fit}          # novelty is judged against the FIT blocks, so the calibration blocks can show what a normal day does
    scored = [e for e in ev if e["kind"] in ("attack", "benign")]
    attack = [e for e in scored if e["kind"] == "attack"]
    benign = [e for e in scored if e["kind"] == "benign"]
    res = {"experiment": "C", "host": bh["host"], "platform": bh["platform"], "prefixes": list(prefixes), "seeds": list(seeds),
           "episodes": {"baseline": len(base), "fit": len(fit), "calibration": len(cal), "eval_attack": len(attack), "eval_benign": len(benign),
                        "eval_ambient_connections_skipped": eh["stats"]["ambient"]},
           "by_scenario": {}, "scorers": {}, "limits": LIMITS, "stats": {"baseline": bh["stats"], "eval": eh["stats"]}}
    for sc in sorted({e["scenario_id"] for e in scored}):
        xs = [e for e in scored if e["scenario_id"] == sc]
        res["by_scenario"][sc] = {"kind": xs[0]["kind"], "runs": len({e["run_id"] for e in xs}), "episodes": len(xs), "connections_median": float(np.median([e["n"] for e in xs])),
                                  "connections_max": max(e["n"] for e in xs), "clock": sorted({e["clock"] for e in xs}), "coalesced_connections": sum(e["coalesced"] for e in xs)}
    gs = GapStats().fit(fit)
    labels = [e["kind"] == "attack" for e in scored]
    groups = [(e["run_id"], e["p_start"]) for e in scored]

    gm, em = GapMahalanobis().fit(fit, gs), EwmaGapMahalanobis().fit(fit, gs)
    S = {}
    for n in prefixes:
        S[("novel_pair", n)] = ([1.0 if (e["prog"], e["dest"]) not in known else 0.0 for e in scored], [0.0 if (e["prog"], e["dest"]) in known else 1.0 for e in cal])
        for nm, fn in (("cv_regularity", cv_regularity), ("band_share", band_share)):
            S[(nm, n)] = ([fn(gaps(e, n)) if e["n"] >= n else float("nan") for e in scored], [fn(gaps(e, n)) if e["n"] >= n else float("nan") for e in cal])
        for m in (gm, em):
            S[(m.name, n)] = (prefix_scores(m.step_scores, scored, n), prefix_scores(m.step_scores, cal, n))
    seed_scores = defaultdict(list)
    for v in ("snn", "zero_rec", "reset_each", "shuffled_gaps"):
        for s in seeds:
            m = SnnGap(v, s).fit(fit, gs)
            for n in prefixes:
                seed_scores[(v, n)].append((prefix_scores(m.step_scores, scored, n), prefix_scores(m.step_scores, cal, n)))
    for n in prefixes:
        row = {}
        have = np.array([e["n"] >= n for e in scored])
        lab = [b for b, h in zip(labels, have) if h]
        grp = [g for g, h in zip(groups, have) if h]
        row["episodes_scorable"] = {"attack": int(sum(1 for b in lab if b)), "benign": int(sum(1 for b in lab if not b)), "attack_runs": len({g for b, g in zip(lab, grp) if b}),
                                    "attack_runs_total": len({(e["run_id"]) for e in attack}), "calibration": int(sum(1 for e in cal if e["n"] >= n))}
        names = [k[0] for k in S if k[1] == n]
        for nm in names:
            sc_all = S[(nm, n)][0]
            row[nm] = _summ(nm, [sc_all], [S[(nm, n)][1]], scored, labels, groups, have, cal, n, boot)
        for v in ("snn", "zero_rec", "reset_each", "shuffled_gaps"):
            ss = seed_scores[(v, n)]
            row[v] = _summ(v, [a for a, _ in ss], [b for _, b in ss], scored, labels, groups, have, cal, n, boot)
        res["scorers"][str(n)] = row
    res["verdict"] = verdict(res, S, seed_scores, scored, labels, groups, boot, prefixes, seeds)
    res["provenance"] = {"base": {"file": os.path.basename(base_path), "events_sha256": bh["events"]["sha256"], "capture_sha256": bh["capture"]["sha256"], "git_sha": bh["git_sha"]},
                         "eval": {"file": os.path.basename(eval_path), "events_sha256": eh["events"]["sha256"], "capture_sha256": eh["capture"]["sha256"], "git_sha": eh["git_sha"]},
                         "versions": RE._versions(), "bootstrap_resamples": boot}
    return res


def _auc(scores, labels):
    s = np.array(scores, dtype=float)
    ok = ~np.isnan(s)
    y = np.array([1 if b else 0 for b in labels])[ok]
    if y.sum() in (0, len(y)):
        return None
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(y, s[ok]))


def _summ(name, score_lists, cal_lists, scored, labels, groups, have, cal, n, boot):
    """AUROC (mean over seeds for the SNN), run-level interval, and the recall row at the calibration threshold."""
    aucs = [_auc([s for s, h in zip(sc, have) if h], [b for b, h in zip(labels, have) if h]) for sc in score_lists]
    aucs = [a for a in aucs if a is not None]
    out = {"auroc": None if not aucs else round(float(np.mean(aucs)), 4)}
    if len(aucs) > 1:
        out["auroc_per_seed"] = {"min": round(min(aucs), 4), "median": round(float(np.median(aucs)), 4), "max": round(max(aucs), 4)}
    if boot and len(score_lists) == 1:
        sc = [s for s, h in zip(score_lists[0], have) if h]
        ci = RE._bootstrap_rank(sc, [b for b, h in zip(labels, have) if h], [g for g, h in zip(groups, have) if h], boot)
        out["auroc_ci95"] = (ci or {}).get("auroc_ci95")
    rows = []
    for sc, cs in zip(score_lists, cal_lists):
        cs = [c for c in cs if not (isinstance(c, float) and math.isnan(c))]
        if not cs:
            rows.append(None)
            continue
        thr = max(cs)
        det, runs = set(), set()
        al_b = defaultdict(lambda: [0, 0])
        for e, s, h in zip(scored, sc, have):
            if e["kind"] == "attack":
                runs.add(e["run_id"])
                if h and s > thr:
                    det.add(e["run_id"])
            elif h:
                al_b[e["scenario_id"]][1] += 1
                al_b[e["scenario_id"]][0] += 1 if s > thr else 0
        rows.append({"threshold": thr, "attack_runs_detected": len(det), "attack_runs": len(runs),
                     "benign_episodes_alerted": sum(v[0] for v in al_b.values()), "benign_episodes": sum(v[1] for v in al_b.values()),
                     "benign_alerts_by_scenario": {k: "%d/%d" % tuple(v) for k, v in sorted(al_b.items()) if v[0]}})
    out["at_calibration_max"] = rows[0] if len(rows) == 1 else [r for r in rows]
    return out


def verdict(res, S, seed_scores, scored, labels, groups, boot, prefixes, seeds):
    long_n = [n for n in prefixes if n >= 8]
    shown_any, notes = False, []
    for n in long_n:
        have = np.array([e["n"] >= n for e in scored])
        lab = [b for b, h in zip(labels, have) if h]
        grp = [g for g, h in zip(groups, have) if h]
        if not any(lab) or all(lab):
            notes.append("n=%d: not both classes scorable" % n)
            continue
        pick = lambda lst: [x for x, h in zip(lst, have) if h]
        aucs = {}
        for nm in PERIODICITY + ("ewma_gap_mahalanobis",):
            aucs[nm] = _auc(pick(S[(nm, n)][0]), lab)
        snn_scores = [pick(a) for a, _ in seed_scores[("snn", n)]]
        snn_auc = float(np.mean([_auc(s, lab) for s in snn_scores]))
        aucs["snn_mean"] = snn_auc
        non = {nm: _auc(pick(S[(nm, n)][0]), lab) for nm in NONTEMPORAL}
        best_t = max((v for v in aucs.values() if v is not None), default=None)
        best_n = max((v for v in non.values() if v is not None), default=None)
        t_name = max((k for k, v in aucs.items() if v is not None), key=lambda k: aucs[k], default=None)
        n_name = max((k for k, v in non.items() if v is not None), key=lambda k: non[k], default=None)
        if best_t is None or best_n is None:
            continue
        a = snn_scores if t_name == "snn_mean" else [pick(S[(t_name, n)][0])]
        b = [pick(S[(n_name, n)][0])]
        bt = SC.paired_run_bootstrap(a, b, lab, grp, B=boot) if boot else {"mean_diff": round(best_t - best_n, 4), "ci95": None}
        ok = (best_t - best_n) >= MARGIN and bt["ci95"] is not None and bt["ci95"][0] > 0
        shown_any = shown_any or ok
        notes.append("n=%d: best temporal %s %.3f vs best non-temporal %s %.3f, difference %.3f, paired interval %s -> %s" % (n, t_name, best_t, n_name, best_n, best_t - best_n, bt["ci95"], "SHOWN" if ok else "not shown"))
    snn_notes = []
    for n in long_n:
        have = np.array([e["n"] >= n for e in scored])
        lab = [b for b, h in zip(labels, have) if h]
        grp = [g for g, h in zip(groups, have) if h]
        if not any(lab) or all(lab):
            continue
        pick = lambda lst: [x for x, h in zip(lst, have) if h]
        sn = [pick(a) for a, _ in seed_scores[("snn", n)]]
        out = {}
        for ctrl in ("zero_rec", "reset_each", "shuffled_gaps"):
            cs = [pick(a) for a, _ in seed_scores[(ctrl, n)]]
            bt = SC.paired_run_bootstrap(sn, cs, lab, grp, B=boot) if boot else {"mean_diff": None, "ci95": None}
            ahead = sum(1 for x, y in zip(sn, cs) if _auc(x, lab) > _auc(y, lab))
            out[ctrl] = {"mean_diff": bt["mean_diff"], "ci95": bt["ci95"], "seeds_ahead": "%d/%d" % (ahead, len(seeds))}
        per = {nm: _auc(pick(S[(nm, n)][0]), lab) for nm in PERIODICITY}
        bp = max(per, key=lambda k: per[k] if per[k] is not None else -1)
        bt = SC.paired_run_bootstrap(sn, [pick(S[(bp, n)][0])], lab, grp, B=boot) if boot else {"mean_diff": None, "ci95": None}
        out["vs_best_periodicity"] = {"statistic": bp, "mean_diff": bt["mean_diff"], "ci95": bt["ci95"],
                                      "beats": bool(bt["mean_diff"] is not None and bt["mean_diff"] >= MARGIN and bt["ci95"] is not None and bt["ci95"][0] > 0)}
        out["memory_used"] = bool(all(out[c]["mean_diff"] is not None and out[c]["mean_diff"] >= MARGIN and out[c]["ci95"] is not None and out[c]["ci95"][0] > 0
                                      and int(out[c]["seeds_ahead"].split("/")[0]) >= 8 for c in ("zero_rec", "reset_each")))
        snn_notes.append({"n": n, **out})
    return {"temporal_information_shown": shown_any, "per_prefix": notes, "snn": snn_notes,
            "rule": "temporal scorer must beat the best non-temporal one by >= %.2f AUROC with a paired run-level interval above 0 at some n >= 8" % MARGIN}


LIMITS = [
    "dev split only; one machine per run; platforms are never pooled; not a test result and not a claim of detection accuracy",
    "episodes of one run share one timer, so the effective sample is the number of RUNS (about 3 per variant); every interval resamples whole runs and is wide",
    "the beacon scenarios are our own scripts with a fixed gap (and a small jitter for the slow variant); a real implant's jitter, sleep and burst patterns are not represented",
    "benign periodic look-alikes exist only as far as the catalogue has them (a 6-call health poll at a fixed 5 s interval, browse, curl, sync, inventory); a benign flow longer than that is not in the data",
    "the baseline holds only the repeated flows a quiet day contains; the learned gap models are fitted on those and nothing else (the report states how many gap steps that is)",
    "connection times use the agent clock when every event has it; events the agent coalesced are counted per episode (a coalesced burst is one timestamp)",
    "no label, run id or process tree reaches a scorer; the process tree only says afterwards which episodes are the attack",
]


def render(res):
    L = ["EXPERIMENT C: event-level beacon detection, temporal information vs periodicity statistics (%s, %s); dev split, one machine, not a test result" % (res["host"], res["platform"]), "",
         "episodes: %s" % res["episodes"], ""]
    L.append("SCENARIOS (episodes with at least %d connections): connections median / max, runs" % MIN_CONN)
    for sc, d in res["by_scenario"].items():
        L.append("  %-30s %-7s runs %2d episodes %3d  connections median %5.1f max %4d  clock %s  coalesced %d" % (sc, d["kind"], d["runs"], d["episodes"], d["connections_median"], d["connections_max"], ",".join(d["clock"]), d["coalesced_connections"]))
    for n, row in res["scorers"].items():
        e = row["episodes_scorable"]
        L += ["", "PREFIX n=%s connections: scorable attack episodes %d (%d of %d runs), benign episodes %d, calibration episodes %d" % (n, e["attack"], e["attack_runs"], e["attack_runs_total"], e["benign"], e["calibration"])]
        for nm, d in row.items():
            if nm == "episodes_scorable":
                continue
            r = d["at_calibration_max"]
            r = r[0] if isinstance(r, list) and r else r
            rec = "no calibration episode" if not r else "at calibration max: attack runs %d/%d, benign episodes alerted %d/%d %s" % (r["attack_runs_detected"], r["attack_runs"], r["benign_episodes_alerted"], r["benign_episodes"], r["benign_alerts_by_scenario"] or "")
            extra = (" seeds min/med/max %s" % d["auroc_per_seed"]) if "auroc_per_seed" in d else ""
            L.append("  %-22s AUROC %s %s%s | %s" % (nm, d["auroc"], d.get("auroc_ci95", ""), extra, rec))
    v = res["verdict"]
    L += ["", "TEMPORAL INFORMATION: %s" % ("SHOWN" if v["temporal_information_shown"] else "NOT SHOWN"), "  rule: " + v["rule"]] + ["  " + x for x in v["per_prefix"]]
    for s in v["snn"]:
        L.append("  SNN at n=%d: memory used %s; vs zero_rec %s, reset_each %s, shuffled_gaps %s; vs best periodicity (%s) %s" % (
            s["n"], s["memory_used"], (s["zero_rec"]["mean_diff"], s["zero_rec"]["ci95"], s["zero_rec"]["seeds_ahead"]), (s["reset_each"]["mean_diff"], s["reset_each"]["ci95"], s["reset_each"]["seeds_ahead"]),
            (s["shuffled_gaps"]["mean_diff"], s["shuffled_gaps"]["ci95"]), s["vs_best_periodicity"]["statistic"], (s["vs_best_periodicity"]["mean_diff"], s["vs_best_periodicity"]["ci95"], "BEATS" if s["vs_best_periodicity"]["beats"] else "does not beat")))
    L += ["", "NOT eligible for promotion whatever the numbers: one %s machine, no unseen-variant validation, no three-machine replication" % res["platform"], "", "LIMITS:"] + ["  - " + x for x in res["limits"]]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    for a in ("--host", "--events", "--capture", "--platform", "--out"):
        b.add_argument(a, required=True)
    b.add_argument("--role", required=True, choices=("baseline", "eval"))
    b.add_argument("--force", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("--base", required=True)
    r.add_argument("--eval", required=True)
    r.add_argument("--boot", type=int, default=300)
    r.add_argument("--json", default="")
    a = ap.parse_args(argv)
    ex = os.path.expanduser
    try:
        if a.cmd == "build":
            h = build(ex(a.events), ex(a.capture), a.host, a.platform, a.role, ex(a.out), a.force)
            print("flowseq cache %s: %s, %d episodes %s, stats %s" % (a.out, a.role, h["n_episodes"], h["counts"], h["stats"]))
            return 0
        res = run(ex(a.base), ex(a.eval), boot=a.boot)
    except (RC.CacheError, C.CaptureError) as e:
        print("beacon_sequences: " + str(e), file=sys.stderr)
        return 2
    print(render(res))
    if a.json:
        out = ex(a.json)
        if os.path.exists(out):
            print("beacon_sequences: %s exists: not overwritten" % out, file=sys.stderr)
            return 2
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
