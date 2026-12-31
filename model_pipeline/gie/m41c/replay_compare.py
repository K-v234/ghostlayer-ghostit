"""M4.1c replay comparer: the unchanged live layer next to the isolated R014 and T1547 candidates (offline, existing Linux captures only).

  python3 -m model_pipeline.gie.m41c.replay_compare --host H --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT
        [--skip-detection] [--expect-m40 D] [--expect-a D] [--expect-r014-benign N] [--expect-r014-total N] [--expect-t1547-benign-ctx N] [--expect-t1547-total N]

The M4.0a replay runs unchanged. An observer subclass looks at every event AFTER the live layer handled it and records (a) every live R014 firing with the context the candidates need, (b) every event
the live T1547 function accepts. Candidates are evaluated afterwards, each on its own, on that record. Nothing feeds back into the live objects, so the M4.0 and M4.0a digests must be reproduced.
--skip-detection leaves out the engine's own type=detection records (Reference-S); without it the run is Reference-O. The two are never merged.
Reconciliation: the ORIGINAL column of each detector must equal the live stored hits and the Step 0 counts exactly; a mismatch is a FAIL and the run is not to be interpreted.
A reduction in benign hits is not an improvement when attack recall is lost; the report gives both and selects nothing."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie.m41c import candidates as CD

LIMIT_SAMPLES = 12
BENIGN_CONTEXT = ("baseline", "benign", "outside")

LIMITS = [
    "Linux, one physical lab machine; attack families are simulated lab families; the benign baseline is short and the workspace /tmp/ghostlab says nothing about customer machines.",
    "R014 attack recall is measured on one scenario family (ransomware_like, 4 runs); every interval is wide. Fewer alerts is not better detection.",
    "The replay export has no open flags (the harness writes 0 for every row and the Linux store holds 0): T-D cannot use write intent and returns UNSCORABLE for opens.",
    "T1547 and R017 recall are UNMEASURABLE: the Linux captures contain no persistence attack family.",
    "R14-B thresholds were fixed before the run (K=10, 20, 50 side by side); none is selected. Breadth counts opens and is not proof of malicious behaviour.",
    "R14-C uses the rule's own shell set as a structural property of the parent chain; the earlier measurement showed benign and attack hits share the bash-under-bash shape, so a negative result is expected and kept.",
    "Stored hits are once per second per (comm, tree) as in the live replay; T1547 units are raw matches and a minute-level incident proxy, not production incidents.",
    "R14-D (product-owned paths) is excluded by owner decision D-E1; no product-path or process-name exclusion exists in this code.",
]


def _group(where):
    if where == "baseline":
        return "baseline"
    if where == "outside runs":
        return "outside"
    if where.startswith("benign"):
        return "benign"
    if where.startswith("attack"):
        return "attack"
    return "other"


class M41cReplay(A.ReplayA):
    INSTANCE = None
    SKIP_DETECTION = False

    def __init__(self, tmp):
        super().__init__(tmp)
        M41cReplay.INSTANCE = self
        self.ctx = CD.Context()
        self.firings = []
        self.live_stored = Counter()
        self.skipped = Counter()
        self.per_by_phase = {}
        self.t_counts = Counter()
        self.t_reasons = Counter()
        self.t_samples = defaultdict(list)
        self.t_min = defaultdict(set)
        self.t_paths = tuple(self.det.mg.T1547_PATHS)
        self.exec_without_file = 0
        self.exec_total = self.exec_tmp_indexed = 0
        self.live_stored_path = Counter()
        self.breadth_hist = defaultdict(Counter)
        self.breadth_max = Counter()
        self.firings_no_pid = 0
        self._cur_ev, self._ev_live, self._in_flush = None, [], False

    def set_periods(self, per, phase):
        super().set_periods(per, phase)
        self.per_by_phase[phase] = per

    def _label(self, ts, tree):
        if self.rec.phase == "baseline":
            return "baseline", None
        p = R._label_of(ts, self.cur)
        if p is None:
            return "outside", None
        if p.get("label") == "benign":
            return "benign", p
        if p.get("label") == "malicious":
            return ("attack" if tree else "coincidental"), p
        return "other", p

    def _where(self, ts):
        if self.rec.phase == "baseline":
            return "baseline"
        p = R._label_of(ts, self.cur)
        if p is None:
            return "outside runs"
        if p.get("label") == "malicious":
            return "attack:%s" % p.get("family")
        if p.get("label") == "benign":
            return "benign:%s" % p.get("scenario_id")
        return "other"

    def _add_hit(self, h):
        n0 = len(self.hits)
        if not self._in_flush and self._cur_ev is not None:
            self._ev_live.append((h.kind, h.rule))
        super()._add_hit(h)
        if len(self.hits) > n0 and not self._in_flush and h.kind == "rule" and h.rule == "R014":
            cls, _ = self._label(h.ts, h.tree)
            self.live_stored[(self.rec.phase, cls)] += 1
            fl = ((self._cur_ev or {}).get("file") or "")
            self.live_stored_path[(self.rec.phase, cls, VICTIM_DIR in fl)] += 1

    def _flush_batch(self):
        self._in_flush = True
        try:
            super()._flush_batch()
        finally:
            self._in_flush = False

    def feed(self, e, tree):
        if self.SKIP_DETECTION and e.get("type") == "detection":
            self.skipped[(self.rec.phase, "detection")] += 1
            return
        self._ev_live = []
        self._cur_ev = e
        super().feed(e, tree)
        self._cur_ev = None
        self._observe(e, tree)

    def _observe(self, e, tree):
        ph, ts, et = self.rec.phase, e["ts"], e["type"]
        comm, file_, pid = e.get("comm") or "", e.get("file") or "", e.get("pid") or 0
        scope = R._scope(e)
        self.ctx.see(ph, ts)
        if et == "exec":
            self.exec_total += 1
            if not file_:
                self.exec_without_file += 1
            elif CD.is_tmp_path(file_):
                self.ctx.add_exec(scope, file_, ts)
                self.exec_tmp_indexed += 1
        breadth = 0
        if et in CD.R014_TYPES and comm in CD.SHELLS and CD.is_tmp_path(file_) and pid:
            breadth = self.ctx.breadth(scope, pid, file_, ts)
        if ("rule", "R014") in self._ev_live:
            cls, p = self._label(ts, tree)
            parent = self.cache.get(scope + (e.get("ppid", 0),), "") or None
            self.breadth_hist[cls][_bucket(breadth)] += 1
            self.breadth_max[cls] = max(self.breadth_max[cls], breadth)
            if not pid:
                self.firings_no_pid += 1
            if len(self.firings) < 2_000_000:
                self.firings.append(CD.Firing(phase=ph, where=self._where(ts), cls=cls, ts=ts, comm=comm, pid=pid, ppid=e.get("ppid") or 0, type=et, file=file_, tree=bool(tree), scope=scope,
                                              parent=parent, breadth=breadth, run_id=(p or {}).get("run_id"), family=(p or {}).get("family")))
        if file_ and self.det.mg.check_t1547_persistence(file_):
            where = self._where(ts)
            grp = _group(where)
            self.t_counts[("T1547", ph, grp)] += 1
            view = {"type": et, "file": file_, "comm": comm}
            for name, fn in CD.T_CANDIDATES.items():
                v, code, detail = fn(view, self.t_paths, False)       # the export carries no flags: never observed here
                self.t_counts[(name, grp, v.value)] += 1
                self.t_reasons[(name, v.value, code, grp)] += 1
                if v is CD.Verdict.RETAIN:
                    self.t_min[(name, grp)].add((where, et, int(ts // 60)))
                if name != "ORIGINAL" and v is not CD.Verdict.RETAIN and len(self.t_samples[(name, v.value)]) < LIMIT_SAMPLES:
                    self.t_samples[(name, v.value)].append({"code": code, "detail": detail[:140], "type": et, "comm": comm, "file": file_[:80], "where": where})


# ---------------------------------------------------------------------------------------- report
VICTIM_DIR = "/tmp/ghostlab/victim"


def _bucket(n):
    for hi, lab in ((0, "0"), (1, "1"), (4, "2-4"), (9, "5-9"), (19, "10-19"), (49, "20-49")):
        if n <= hi:
            return lab
    return "50+"


def _fam(inst):
    fams = defaultdict(set)
    for p in inst.per_by_phase.get("eval", []):
        if p.get("kind") == "run" and p.get("label") == "malicious":
            fams[p["family"]].add(p["run_id"])
    return fams


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _cls_counts(firings, verdicts, want):
    c = Counter()
    for f, v in zip(firings, verdicts):
        if v is want:
            c[f.cls] += 1
    return dict(sorted(c.items()))


def _stored_view(d):
    return {"%s|%s" % k: n for k, n in sorted(d.items())}


def build_r014(inst):
    fir, ctx = inst.firings, inst.ctx
    base_span = sum(p["end"] - p["start"] for p in inst.per_by_phase.get("baseline", []) if p.get("label") == "benign")
    fams = _fam(inst)
    out = {}
    for name, fn in CD.R14_CANDIDATES.items():
        res = [fn(f, ctx) for f in fir]
        verd = [r[0] for r in res]
        kept = CD.dedup_stored(fir, verd, (CD.Verdict.RETAIN,))
        kept_or_un = CD.dedup_stored(fir, verd, (CD.Verdict.RETAIN, CD.Verdict.UNSCORABLE))
        side = lambda f: "victim" if VICTIM_DIR in f.file else "other"
        by_path = CD.dedup_stored(fir, verd, (CD.Verdict.RETAIN,), side)
        by_path_un = CD.dedup_stored(fir, verd, (CD.Verdict.RETAIN, CD.Verdict.UNSCORABLE), side)
        reasons = Counter()
        samples = defaultdict(list)
        for f, (v, code, detail) in zip(fir, res):
            reasons[(v.value, code, f.cls)] += 1
            if name != "ORIGINAL" and v is not CD.Verdict.RETAIN and len(samples[(v.value, code)]) < LIMIT_SAMPLES:
                samples[(v.value, code)].append({"detail": detail[:140], "comm": f.comm, "parent": f.parent, "type": f.type, "file": f.file[:80], "where": f.where})
        hit_runs, hit_or_un = defaultdict(set), defaultdict(set)
        for f, v in zip(fir, verd):
            if f.cls == "attack" and f.run_id:
                if v is CD.Verdict.RETAIN:
                    hit_runs[f.family].add(f.run_id)
                if v is not CD.Verdict.REMOVE:
                    hit_or_un[f.family].add(f.run_id)
        attack = {}
        for fam, ids in sorted(fams.items()):
            lo, hi = len(hit_runs[fam] & ids), len(hit_or_un[fam] & ids)
            attack[fam] = {"runs": len(ids), "detected_retained_only": lo, "wilson95": R._wilson(lo, len(ids)), "detected_if_unscorable_counted": hi, "wilson95_upper_bound_case": R._wilson(hi, len(ids))}
        base_k = kept.get(("baseline", "baseline"), 0)
        out[name] = {
            "raw_firings_by_verdict": {v.value: _cls_counts(fir, verd, v) for v in CD.Verdict},
            "stored_retained": _stored_view(kept), "stored_retained_or_unscorable": _stored_view(kept_or_un),
            "stored_retained_by_path": dict(sorted(by_path.items())), "stored_retained_or_unscorable_by_path": dict(sorted(by_path_un.items())),
            "benign_context_stored_retained": by_path.get("other", 0),
            "benign_context_stored_retained_or_unscorable": by_path_un.get("other", 0),
            "baseline_stored_per_day_retained": round(base_k / base_span * 86400.0, 1) if base_span else None,
            "attack_recall_by_family": attack,
            "reasons": {"%s|%s|%s" % k: n for k, n in sorted(reasons.items())},
            "removed_or_unscorable_samples": {"%s|%s" % k: v for k, v in samples.items()},
        }
    live_total = {"%s|%s" % k: n for k, n in sorted(inst.live_stored.items())}
    ident = out["ORIGINAL"]["stored_retained"]
    live_benign_by_class = sum(n for (ph, cl), n in inst.live_stored.items() if cl in ("baseline", "benign"))
    # Reconciliation with the Step 0 accounting, which partitioned stored hits by path alone: under the victim directory = attack side,
    # everything else = benign context. (The tree-attributed class is a different, finer view and is reported separately.)
    live_benign = sum(n for (ph, cl, vic), n in inst.live_stored_path.items() if not vic)
    live_attack_path = sum(n for (ph, cl, vic), n in inst.live_stored_path.items() if vic)
    parents = defaultdict(Counter)
    for f in fir:
        parents[f.cls][f.parent or "(unknown)"] += 1
    return {"candidates": out, "live_stored_by_phase_class": live_total, "live_stored_benign_context": live_benign, "live_stored_benign_context_by_class_only": live_benign_by_class, "live_stored_attack_by_path": live_attack_path,
            "live_stored_by_phase_class_victim": {"%s|%s|%s" % (ph, cl, "victim" if vic else "other"): n for (ph, cl, vic), n in sorted(inst.live_stored_path.items())},
            "diagnostics": {"exec_total": inst.exec_total, "exec_without_file": inst.exec_without_file, "exec_tmp_indexed": inst.exec_tmp_indexed, "firings_without_pid": inst.firings_no_pid,
                            "breadth_histogram_by_class": {k: dict(v) for k, v in sorted(inst.breadth_hist.items())}, "breadth_max_by_class": dict(inst.breadth_max)}, "live_stored_total": sum(inst.live_stored.values()),
            "original_equals_live_per_phase_class": ident == _stored_view(inst.live_stored), "raw_firings": len(fir), "parent_comm_by_class": {k: dict(v.most_common(15)) for k, v in sorted(parents.items())},
            "exec_events_without_file": inst.exec_without_file, "exec_index_full": ctx.exec_index_full}


def build_t1547(inst):
    c = inst.t_counts
    groups = ("baseline", "benign", "outside", "attack", "other")
    total = sum(n for (k, ph, g), n in c.items() if k == "T1547")
    bctx = sum(n for (k, ph, g), n in c.items() if k == "T1547" and g in BENIGN_CONTEXT)
    cands = {}
    for name in CD.T_CANDIDATES:
        row = {v.value: {g: c[(name, g, v.value)] for g in groups if c[(name, g, v.value)]} for v in CD.Verdict}
        bc = {v.value: sum(c[(name, g, v.value)] for g in BENIGN_CONTEXT) for v in CD.Verdict}
        cands[name] = {"matches_by_verdict_and_group": row, "benign_context_by_verdict": bc,
                       "retained_minute_incident_proxy": {g: len({m for m in inst.t_min.get((name, g), set())}) for g in groups if inst.t_min.get((name, g))},
                       "reasons": {"%s|%s|%s" % (v, code, g): n for (nm, v, code, g), n in sorted(inst.t_reasons.items()) if nm == name},
                       "removed_or_unscorable_samples": {"%s" % v: s for (nm, v), s in inst.t_samples.items() if nm == name}}
    return {"matches_total": total, "benign_context_total": bctx, "by_phase_group": {"%s|%s" % (ph, g): n for (k, ph, g), n in sorted(c.items()) if k == "T1547"}, "candidates": cands,
            "flags_observed": False, "note": "recall unmeasurable (no persistence attack family); flags never observed in the export"}


def run(a):
    orig = A.ReplayA
    M41cReplay.INSTANCE = None
    M41cReplay.SKIP_DETECTION = bool(getattr(a, "skip_detection", False))
    A.ReplayA = M41cReplay
    try:
        base = A.run(a)
    finally:
        A.ReplayA = orig
    inst = M41cReplay.INSTANCE
    rep = {"preregistered": CD.PREREGISTERED, "r014": build_r014(inst), "t1547": build_t1547(inst), "skipped_detection_records": {"%s|%s" % k: n for k, n in inst.skipped.items()}, "limits": LIMITS}
    res = {"reference": "S" if M41cReplay.SKIP_DETECTION else "O", "candidate": rep, "m40_digest": base["m40_digest"], "digest_a": base["digest_a"], "meta": base["meta"], "engine": base["engine"]}
    res["digest_e"] = _digest(rep)
    checks = {}
    for key, flag in (("m40_digest", "expect_m40"), ("digest_a", "expect_a")):
        exp = getattr(a, flag, "") or ""
        checks[key] = {"value": base[key], "expected": exp or None, "status": ("PASS" if base[key] == exp else "FAIL") if exp else "NOT CHECKED"}
    for key, flag, val in (("r014_benign_stored", "expect_r014_benign", rep["r014"]["live_stored_benign_context"]), ("r014_total_stored", "expect_r014_total", rep["r014"]["live_stored_total"]),
                           ("t1547_benign_context", "expect_t1547_benign_ctx", rep["t1547"]["benign_context_total"]), ("t1547_total", "expect_t1547_total", rep["t1547"]["matches_total"])):
        exp = getattr(a, flag, None)
        checks[key] = {"value": val, "expected": exp, "status": ("PASS" if val == int(exp) else "FAIL") if exp not in (None, "") else "NOT CHECKED"}
    checks["r014_original_equals_live"] = {"value": rep["r014"]["original_equals_live_per_phase_class"], "expected": True, "status": "PASS" if rep["r014"]["original_equals_live_per_phase_class"] else "FAIL"}
    res["checks"] = checks
    return res


def render(r):
    c = r["candidate"]
    L = ["M4.1c replay comparison  %s  reference-%s  code %s  digest_e %s  m40_digest %s  digest_a %s" % (r["meta"]["host"], r["reference"], r["meta"]["code_sha"][:10], r["digest_e"], r["m40_digest"], r["digest_a"]),
         "checks: %s" % {k: v["status"] for k, v in r["checks"].items()}, "preregistered: %s" % c["preregistered"], "",
         "R014  live stored by phase|class %s  (benign context %d, total %d)  raw firings %d" % (c["r014"]["live_stored_by_phase_class"], c["r014"]["live_stored_benign_context"], c["r014"]["live_stored_total"], c["r014"]["raw_firings"])]
    L.append("  by path (victim dir vs other): %s  | benign context by path %d, by class only %d, attack by path %d" % (c["r014"]["live_stored_by_phase_class_victim"], c["r014"]["live_stored_benign_context"], c["r014"]["live_stored_benign_context_by_class_only"], c["r014"]["live_stored_attack_by_path"]))
    L.append("  diagnostics: %s" % c["r014"]["diagnostics"])
    for n, v in c["r014"]["candidates"].items():
        L.append("  %-12s raw %s  stored retained %s  benign-ctx(non-victim path) retained %s (or unscorable %s)  by path %s" % (n, v["raw_firings_by_verdict"], v["stored_retained"], v["benign_context_stored_retained"], v["benign_context_stored_retained_or_unscorable"], v["stored_retained_by_path"]))
        for fam, a in v["attack_recall_by_family"].items():
            L.append("      attack %-22s %d/%d  wilson %s   if unscorable counted %d/%d" % (fam, a["detected_retained_only"], a["runs"], a["wilson95"], a["detected_if_unscorable_counted"], a["runs"]))
    L += ["", "T1547  matches %d  benign context %d" % (c["t1547"]["matches_total"], c["t1547"]["benign_context_total"])]
    for n, v in c["t1547"]["candidates"].items():
        L.append("  %-8s benign-context by verdict %s   all groups %s" % (n, v["benign_context_by_verdict"], v["matches_by_verdict_and_group"]))
    L += ["", "LIMITS"] + ["  - " + x for x in c["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="replay_compare")
    p.add_argument("--host", required=True)
    for k in ("base-events", "base-capture", "eval-events", "eval-capture"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--json", default="")
    p.add_argument("--text", default="")
    p.add_argument("--skip-detection", action="store_true")
    for k in ("expect-m40", "expect-a"):
        p.add_argument("--" + k, default="")
    for k in ("expect-r014-benign", "expect-r014-total", "expect-t1547-benign-ctx", "expect-t1547-total"):
        p.add_argument("--" + k, default=None)
    a = p.parse_args(argv)
    a.platform = "linux"
    try:
        r = run(a)
    except C.CaptureError as ex:
        print("REFUSED: %s" % ex)
        return 2
    txt = render(r)
    print(txt)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(r, fh, indent=1, sort_keys=True, default=str)
    if a.text:
        with open(a.text, "w") as fh:
            fh.write(txt + "\n")
    return 3 if any(c["status"] == "FAIL" for c in r["checks"].values()) else 0


if __name__ == "__main__":
    sys.exit(main())
