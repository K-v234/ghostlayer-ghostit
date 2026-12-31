"""M4.1b B4: paired replay of the unchanged live layer against the isolated candidate (offline, existing captures only).

  python3 -m model_pipeline.gie.m41b.paired_replay --host H --platform P --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT
        [--skip-detection] [--dport-sidecar FILE] [--expect-m40 D] [--expect-a D]

The M4.0a replay runs unchanged (live layer, omitted detectors, score recording). One observer subclass then looks at every event AFTER the live layer has handled it and adds counters of its own:
  * the canonical view (B1): how many events map, are unsupported or malformed, and for each rule how many events it can evaluate, cannot evaluate for a missing field, or may never evaluate here;
  * the candidate verdict per rule, computed by a SEPARATE copy of detection/rules.py and of the LOLBin detector (own state), compared with the live verdict on the same event;
  * sequence rules compared by pid group, never by the stored (rule, comm) key (M4.1b B0d);
  * the command-line normaliser (B2) on recovery-tool executions, next to the live R018 and T1490 verdicts;
  * R017 under explicit flags modes (B3).
Nothing here feeds back into the live objects, so the M4.0 and M4.0a digests must be reproduced (checks). Visibility is not detection: a rule that can see more events has not been shown to detect more.
--skip-detection leaves out the engine's own type=detection records (Reference-S); without it the run is Reference-O. The two are never merged."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from typing import Dict, List, Tuple

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A
from model_pipeline.gie.m41b import cmdline_norm as CN
from model_pipeline.gie.m41b import event_view as EV
from model_pipeline.gie.m41b import flags_modes as FM

SINGLE_RULES = ("R001", "R002", "R003", "R004", "R005", "R006", "R007", "R008", "R012", "R014", "R015", "R016", "R017", "R018")
OTHER_ROWS = ("C14_CMDLINE", "C14_CHAIN", "T1490")
R017_PATHS = ("/etc/cron.d/", "/etc/cron.daily/", ".bashrc", ".profile", "/etc/systemd/system/", "/etc/rc.local")
LIMIT_SAMPLES = 12

LIMITS_D = [
    "Visibility and applicability counts say how many events a rule can look at. They do not say the rule detects anything.",
    "The candidate uses a separate copy of detection/rules.py; time-based state (R014 read de-duplication) uses the real clock in both copies, so a boundary difference of microseconds is possible.",
    "First-match semantics are kept: check_event returns one rule per event, so a rule that fires earlier can mask a later one in both the live and the candidate verdict.",
    "The export has no flags, dport, uid or exe path. dport is joined from the store only when --dport-sidecar is given; flags are never observed, so R017 is bounded by modes (HTTP, EXPORT_ZERO) and TOPIC is not representable.",
    "Sequence batches use the harness's assumed 5 s (the live batch size is not recorded). Sequence verdicts are compared by pid group within a flush.",
    "False-alert numbers are lab baseline extrapolations of stored hits, not incidents and not customer rates.",
    "Lab only: one Windows host and one Linux VM; attack families are the simulated lab families; the Linux captures contain no persistence family.",
]


def load_sidecar(path: str) -> Dict[str, Tuple[int, str]]:
    out = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            try:
                out[r["event_uuid"]] = (int(r.get("dport") or 0), str(r.get("daddr") or ""))
            except (KeyError, TypeError, ValueError):
                continue
    return out


class PairedReplay(A.ReplayA):
    INSTANCE = None
    SKIP_DETECTION = False
    SIDECAR: Dict[str, Tuple[int, str]] = {}
    PLATFORM = "linux"

    def __init__(self, tmp):
        super().__init__(tmp)
        PairedReplay.INSTANCE = self
        self.crules = R._load_spec("ghost_m41b_rules", "detection/rules.py")      # separate module instance: its own R014 state, never shared with the live copy
        self.clol = R._load_spec("ghost_m41b_lolbin", "detectors/lolbin_detector.py").LOLBinDetector()
        self.crules._R014_SEEN.clear()
        self.cnt = defaultdict(Counter)
        self.samples = defaultdict(list)
        self.runs = defaultdict(set)          # (source, rule) -> attack-attributed run ids
        self.norm_runs = defaultdict(set)     # outcome -> run ids (tree attributed)
        self.first = {}                       # (source, run_id) -> first attack-attributed firing ts
        self.seq_firings = []
        self.per_by_phase = {}
        self._cur_ev, self._ev_live, self._in_flush, self._seq_live = None, [], False, []
        self._csec, self._cseen, self._ccache = None, set(), {}
        self._typed = {}
        self._flush_no = 0

    # ---- periods and labels
    def set_periods(self, per, phase):
        super().set_periods(per, phase)
        self.per_by_phase[phase] = per

    def _label(self, ts, tree):
        """-> (class, period). class: baseline, benign, attack (malicious and in the runner tree), coincidental, outside."""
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

    # ---- live hits are recorded as they happen, nothing is changed
    def _add_hit(self, h):
        n0 = len(self.hits)
        if self._in_flush:
            self._seq_live.append((h.rule, h.pid))
        elif self._cur_ev is not None:
            self._ev_live.append((h.kind, h.rule))
        super()._add_hit(h)
        if len(self.hits) > n0 and not self._in_flush:
            cls, _ = self._label(h.ts, h.tree)
            self.cnt["live_stored"][(h.kind + ":" + h.rule, self.rec.phase, cls)] += 1

    def _flush_batch(self):
        snap = defaultdict(list)
        for e, tr in self._batch:
            if e.get("pid"):
                snap[R._scope(e) + (e["pid"],)].append((e, tr))
        self._seq_live, self._in_flush = [], True
        self._flush_no += 1
        try:
            super()._flush_batch()
        finally:
            self._in_flush = False
        if snap:
            self._seq_pair(snap)

    def _seq_pair(self, snap):
        live = Counter(self._seq_live)
        cand, withheld = set(), set()
        plat = self.PLATFORM
        keyinfo = {}
        for k, g in snap.items():
            if len(g) < 2:
                continue
            g.sort(key=lambda x: x[0]["ts"])
            views = []
            for e, _ in g:
                ce = EV.canonicalise(e, plat)
                v = EV.rule_view(ce)
                if v is not None:
                    views.append(v)
            if len(views) < 2:
                continue
            pid = k[-1]
            real = [e for e, _ in g if e.get("type") != "detection"]
            for d in self.crules.check_sequence(views):
                spec = EV.RULE_SPECS.get(d.rule_id)
                status = spec.linux if plat == "linux" else spec.windows
                (cand if status is EV.Applicability.APPLICABLE else withheld).add((d.rule_id, pid))
                keyinfo[(d.rule_id, pid)] = (round(real[0]["ts"], 3) if real else None, len(g) - len(real), any(tr for _, tr in g), g[-1][0]["ts"])
        ph = self.rec.phase
        for key in set(live) | cand:
            rule, pid = key
            side = "both" if (key in live and key in cand) else ("live_only" if key in live else "cand_only")
            self.cnt["seq_pair"][(rule, ph, side)] += 1
            info = keyinfo.get(key)
            if info:
                self.seq_firings.append({"rule": rule, "pid": pid, "phase": ph, "first_real_ts": info[0], "detection_records_in_group": info[1], "side": side}) if len(self.seq_firings) < 20000 else None
        for rule, _pid in withheld:
            self.cnt["seq_withheld"][(rule, ph)] += 1

    def feed(self, e, tree):
        if self.SKIP_DETECTION and e.get("type") == "detection":
            self.cnt["skipped"][(self.rec.phase, "detection")] += 1
            return
        self._ev_live = []
        n_det = len(self.det.hits)
        self._cur_ev = e
        super().feed(e, tree)
        self._cur_ev = None
        self._candidate(e, tree, n_det)

    # ---- candidate side
    def _rules_for(self, ct):
        if ct not in self._typed:
            self._typed[ct] = [r for r in SINGLE_RULES + OTHER_ROWS if EV.RULE_SPECS[r].types is None or ct in EV.RULE_SPECS[r].types]
        return self._typed[ct]

    def _stored(self, rule, e, tree):
        sec = int(e["ts"])
        if sec != self._csec:
            self._csec, self._cseen = sec, set()
        k = ("rule", rule, e.get("comm", ""), bool(tree))
        if k in self._cseen:
            return False
        self._cseen.add(k)
        return True

    def _candidate(self, e, tree, n_det):
        plat, ph = self.PLATFORM, self.rec.phase
        src = e
        if plat == "windows" and e.get("type") == "net_connect" and self.SIDECAR:
            s = self.SIDECAR.get(e.get("id"))
            if s:
                src = dict(e)
                src["dport"], src["daddr"] = s[0], (s[1] or e.get("daddr"))
                self.cnt["sidecar"]["joined"] += 1
            else:
                self.cnt["sidecar"]["missing"] += 1
        ce = EV.canonicalise(src, plat)
        self.cnt["state"][(ph, ce.state.value)] += 1
        if ce.state is not EV.State.OK:
            if len(self.cnt["unsupported_types"]) < 60 or ce.native_type in self.cnt["unsupported_types"]:
                self.cnt["unsupported_types"][(ph, str(ce.native_type))] += 1
            return
        cls, p = self._label(e["ts"], tree)
        self.cnt["canon_map"][(ce.native_type, ce.canonical_type)] += 1
        ct = ce.canonical_type
        out = {}
        for r in self._rules_for(ct):
            oc, why = EV.eligibility(r, ce)
            out[r] = oc
            self.cnt["elig"][(r, ph, oc.value)] += 1
            if oc is EV.Outcome.UNSCORABLE:
                self.cnt["unscorable_why"][(r, why)] += 1
        live = {r for k, r in self._ev_live if k == "rule"}
        # candidate single-event verdict: a separate copy of the unchanged rules on the canonical view
        view = EV.rule_view(ce)
        d = self.crules.check_event(view)
        cand = set()
        if d is not None:
            oc = out.get(d.rule_id)
            if oc is EV.Outcome.EVALUATED:
                cand.add(d.rule_id)
            elif oc is not None:
                self.cnt["withheld"][(d.rule_id, ph, oc.value)] += 1
        for r in live | cand:
            side = "both" if (r in live and r in cand) else ("live_only" if r in live else "cand_only")
            self.cnt["pair"][(r, ph, side)] += 1
            if side != "both" and len(self.samples[(r, side)]) < LIMIT_SAMPLES:
                self.samples[(r, side)].append({"type": e["type"], "comm": e.get("comm"), "file": (e.get("file") or "")[:80], "args": (e.get("args") or "")[:60], "ts": e["ts"], "class": cls})
        for r in live:
            self.cnt["live_raw"][(r, cls)] += 1
        for r in cand:
            self.cnt["cand_raw"][(r, cls)] += 1
            if self._stored(r, e, tree):
                self.cnt["cand_stored"][(r, ph, cls)] += 1
        if p is not None and cls == "attack":
            for r in live:
                self.runs[("live", r)].add(p["run_id"])
                self.first.setdefault(("live", p["run_id"]), e["ts"])
            for r in cand:
                self.runs[("cand", r)].add(p["run_id"])
                self.first.setdefault(("cand", p["run_id"]), e["ts"])
        self._c14(e, ce, tree, cls, p, ph)
        if plat == "windows":
            self._recovery(e, ce, tree, cls, p, n_det)
        elif ct in ("open", "lsm_open", "write"):
            self._r017_modes(e, ce)

    def _c14(self, e, ce, tree, cls, p, ph):
        """The LOLBin rules already speak Windows: the candidate uses the NATIVE comm (stripping .exe would break the chain table) on its own detector copy."""
        live = {(k, r) for k, r in self._ev_live if k in ("c14cmd", "c14chain")}
        cand = set()
        if EV.eligibility("C14_CMDLINE", ce)[0] is EV.Outcome.EVALUATED:
            if self.clol.check_event(EV.rule_view(ce, native_comm=True)):
                cand.add(("c14cmd", "C14_LOLBIN"))
        pid, comm = e.get("pid", 0), e.get("comm", "")
        if pid and comm:
            if len(self._ccache) >= 200000:
                for k in list(self._ccache)[:20000]:
                    del self._ccache[k]
            self._ccache[R._scope(e) + (pid,)] = comm
        parent = self._ccache.get(R._scope(e) + (e.get("ppid", 0),), "")
        if parent and comm:
            if self.clol.check_process_chain(parent, comm):
                cand.add(("c14chain", "C14_CHAIN"))
        elif e.get("ppid"):
            self.cnt["chain_parent_unknown"][ph] += 1
        for k in live | cand:
            side = "both" if (k in live and k in cand) else ("live_only" if k in live else "cand_only")
            self.cnt["c14_pair"][(k[1], ph, side)] += 1
        for k in live:
            self.cnt["c14_live"][(k[1], cls)] += 1
        for k in cand:
            self.cnt["c14_cand"][(k[1], cls)] += 1

    def _recovery(self, e, ce, tree, cls, p, n_det):
        if ce.canonical_type != "exec":
            return
        tool = ce.comm_norm if (ce.comm_norm or "") in CN.RECOVERY_TOOLS else ""
        if not tool and not CN.mentions_recovery_tool(e.get("args")):
            return                                                          # neither a recovery tool nor a line that names one
        r = CN.match_recovery_inhibit(e.get("comm"), e.get("args"))         # a wrapper or host program that names a tool comes back UNSCORABLE, never NO_MATCH
        l018 = any(rr == "R018" for k, rr in self._ev_live if k == "rule")
        l1490 = any(h.rule == "MITRE_T1490" for h in self.det.hits[n_det:])
        self.cnt["recovery"][(cls, tool or "wrapped:" + (ce.comm_norm or "?"), r.outcome.value, r.completeness.value, l018, l1490)] += 1
        if p is not None and cls == "attack":
            self.norm_runs[r.outcome.value].add(p["run_id"])
            self.norm_runs["EXEC"].add(p["run_id"])
            if r.outcome is CN.Outcome.MATCH:
                self.first.setdefault(("norm", p["run_id"]), e["ts"])

    def _r017_modes(self, e, ce):
        f = e.get("file") or ""
        if not any(x in f for x in R017_PATHS):
            return
        base = EV.rule_view(ce)
        for mode in (FM.Mode.EXPORT_ZERO, FM.Mode.HTTP):
            v = FM.apply_mode(base, mode)
            d = self.crules.check_event(dict(v))
            ev = FM.classify(v)
            res = "R017" if (d and d.rule_id == "R017") else ("masked:" + d.rule_id if d else "none")
            self.cnt["r017_modes"][(ce.native_type, mode.value, res, ev.intent.value, self.rec.phase)] += 1


# ---------------------------------------------------------------------------------------- report
def _nest(counter, depth_names):
    out = {}
    for k, v in counter.items():
        cur = out
        for part in k[:-1]:
            cur = cur.setdefault(str(part), {})
        cur[str(k[-1])] = v
    return out


def _fam(inst):
    per = inst.per_by_phase.get("eval", [])
    fams = defaultdict(set)
    for p in per:
        if p.get("kind") == "run" and p.get("label") == "malicious":
            fams[p["family"]].add(p["run_id"])
    return fams


def _cov(inst, runs):
    out = {}
    for fam, ids in sorted(_fam(inst).items()):
        k = len(ids & runs)
        out[fam] = {"runs": len(ids), "hit": k, "wilson95": R._wilson(k, len(ids))}
    return out


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def build_report(inst, platform):
    c = inst.cnt
    base_span = sum(p["end"] - p["start"] for p in inst.per_by_phase.get("baseline", []) if p.get("label") == "benign")
    rules = {}
    for r in SINGLE_RULES + OTHER_ROWS + EV.SEQUENCE_RULES:
        s = EV.RULE_SPECS[r]
        row = {"platform_status": (s.linux if platform == "linux" else s.windows).value, "reason": s.windows_reason if platform == "windows" else "", "canonical_types": sorted(s.types) if s.types else ["any"],
               "required_fields": list(s.fields), "native_comm_kept": s.native_comm}
        row["eligibility_by_phase"] = {ph: {oc: c["elig"][(r, ph, oc)] for oc in ("EVALUATED", "UNSCORABLE", "NOT_APPLICABLE", "UNSUPPORTED", "NOT_ELIGIBLE") if c["elig"][(r, ph, oc)]} for ph in ("baseline", "eval")}
        row["live_raw_by_class"] = {cl: c["live_raw"][(r, cl)] for cl in ("baseline", "benign", "attack", "coincidental", "outside", "other") if c["live_raw"][(r, cl)]}
        row["cand_raw_by_class"] = {cl: c["cand_raw"][(r, cl)] for cl in ("baseline", "benign", "attack", "coincidental", "outside", "other") if c["cand_raw"][(r, cl)]}
        row["pair"] = {ph: {sd: c["pair"][(r, ph, sd)] for sd in ("both", "live_only", "cand_only") if c["pair"][(r, ph, sd)]} for ph in ("baseline", "eval")}
        row["live_stored"] = {"%s|%s" % (ph, cl): n for (kr, ph, cl), n in c["live_stored"].items() if kr == "rule:" + r}
        row["cand_stored"] = {"%s|%s" % (ph, cl): n for (rr, ph, cl), n in c["cand_stored"].items() if rr == r}
        row["withheld_when_it_would_fire"] = {"%s|%s" % (ph, oc): n for (rr, ph, oc), n in c["withheld"].items() if rr == r}
        row["attack_runs_live"] = _cov(inst, inst.runs[("live", r)]) if inst.runs[("live", r)] else {}
        row["attack_runs_candidate"] = _cov(inst, inst.runs[("cand", r)]) if inst.runs[("cand", r)] else {}
        base_stored = sum(n for k, n in row["cand_stored"].items() if k.startswith("baseline|"))
        live_base = sum(n for k, n in row["live_stored"].items() if k.startswith("baseline|"))
        row["baseline_stored_hits_per_day_live"] = round(live_base / base_span * 86400.0, 1) if base_span else None
        row["baseline_stored_hits_per_day_candidate"] = round(base_stored / base_span * 86400.0, 1) if base_span else None
        rules[r] = row
    for r in EV.SEQUENCE_RULES:
        rules[r]["pair"] = {ph: {sd: c["seq_pair"][(r, ph, sd)] for sd in ("both", "live_only", "cand_only") if c["seq_pair"][(r, ph, sd)]} for ph in ("baseline", "eval")}
        rules[r]["withheld_when_it_would_fire"] = {ph: c["seq_withheld"][(r, ph)] for ph in ("baseline", "eval") if c["seq_withheld"][(r, ph)]}
    rec = defaultdict(Counter)
    for (cl, tool, oc, comp, l018, l1490), n in c["recovery"].items():
        rec["%s|%s|%s" % (cl, tool, oc)][("complete:%s" % comp, "live_R018:%s" % l018, "live_T1490:%s" % l1490)] += n
    fams = _fam(inst)
    run_out = {}
    for fam, ids in sorted(fams.items()):
        m = ids & inst.norm_runs["MATCH"]
        u = (ids & inst.norm_runs["UNSCORABLE"]) - m
        nm = (ids & inst.norm_runs["NO_MATCH"]) - m - u
        ex = ids & inst.norm_runs["EXEC"]
        run_out[fam] = {"runs": len(ids), "runs_with_recovery_tool_exec": len(ex), "runs_with_match": len(m), "runs_unscorable_only": len(u), "runs_no_match_only": len(nm),
                        "match_wilson95": R._wilson(len(m), len(ids)), "match_wilson95_among_runs_with_exec": R._wilson(len(m), len(ex)) if ex else None}
    lat = defaultdict(list)
    for (src, rid), t in inst.first.items():
        p = next((q for q in inst.per_by_phase.get("eval", []) if q.get("run_id") == rid), None)
        if p:
            lat[(src, p["family"])].append(round(t - p["start"], 1))
    latency = {"%s|%s" % k: {"n": len(v), "median_s": sorted(v)[len(v) // 2]} for k, v in sorted(lat.items())}
    return {
        "platform": platform,
        "events": {"state_by_phase": _nest(c["state"], 2), "canonical_map": {"%s->%s" % k: n for k, n in c["canon_map"].items()}, "unsupported_types": {"%s|%s" % k: n for k, n in c["unsupported_types"].items()},
                   "skipped_detection_records": {"%s|%s" % k: n for k, n in c["skipped"].items()}, "sidecar": dict(c["sidecar"])},
        "rules": rules,
        "c14": {"pair": _nest(c["c14_pair"], 3), "live_by_class": _nest(c["c14_live"], 2), "candidate_by_class": _nest(c["c14_cand"], 2), "chain_parent_unknown": dict(c["chain_parent_unknown"]),
                "live_stored": {"%s|%s|%s" % (k, ph, cl): n for (k, ph, cl), n in c["live_stored"].items() if k.startswith(("c14cmd", "c14chain"))}},
        "recovery_normaliser": {"by_class_tool_outcome": {k: {"|".join(map(str, kk)): n for kk, n in v.items()} for k, v in sorted(rec.items())}, "per_family_runs": run_out},
        "r017_modes": {"|".join(map(str, k)): n for k, n in sorted(c["r017_modes"].items())} if c["r017_modes"] else {},
        "r017_note": "TOPIC mode (flags as the agent sent them) is not representable from the export; HTTP and EXPORT_ZERO are the bounding modes.",
        "sequence_firings_by_pid": inst.seq_firings[:5000],
        "unscorable_reasons": {"%s|%s" % k: n for k, n in sorted(c["unscorable_why"].items(), key=lambda kv: -kv[1])[:40]},
        "disagreement_samples": {"%s|%s" % k: v for k, v in inst.samples.items()},
        "latency_first_attack_firing": latency,
        "baseline_span_s": base_span,
        "limits": LIMITS_D,
    }


def run(a):
    orig = A.ReplayA
    PairedReplay.INSTANCE = None
    PairedReplay.SKIP_DETECTION = bool(getattr(a, "skip_detection", False))
    PairedReplay.PLATFORM = a.platform
    PairedReplay.SIDECAR = load_sidecar(a.dport_sidecar) if getattr(a, "dport_sidecar", "") else {}
    A.ReplayA = PairedReplay
    try:
        base = A.run(a)
    finally:
        A.ReplayA = orig
    inst = PairedReplay.INSTANCE
    rep = build_report(inst, a.platform)
    res = {"candidate": rep, "reference": "S" if PairedReplay.SKIP_DETECTION else "O", "m40_digest": base["m40_digest"], "digest_a": base["digest_a"], "meta": base["meta"], "engine": base["engine"]}
    res["digest_d"] = _digest(rep)
    checks = {}
    for key, flag in (("m40_digest", "expect_m40"), ("digest_a", "expect_a")):
        exp = getattr(a, flag, "") or ""
        checks[key] = {"value": base[key], "expected": exp or None, "status": ("PASS" if base[key] == exp else "FAIL") if exp else "NOT CHECKED"}
    res["checks"] = checks
    return res


def render(r):
    c = r["candidate"]
    L = ["M4.1b B4 paired replay  %s (%s)  reference-%s  code %s  digest_d %s  m40_digest %s  digest_a %s" % (r["meta"]["host"], r["meta"]["platform"], r["reference"], r["meta"]["code_sha"][:10], r["digest_d"], r["m40_digest"], r["digest_a"]), "",
         "checks: %s" % {k: v["status"] for k, v in r["checks"].items()}, "events: %s" % c["events"]["state_by_phase"], "sidecar: %s" % c["events"]["sidecar"], "",
         "RULES (status; eligibility by phase; live raw / candidate raw by class; pairing by event)"]
    for k, v in c["rules"].items():
        L.append("  %-12s %-14s elig %s  live %s  cand %s  pair %s  withheld %s" % (k, v["platform_status"], v["eligibility_by_phase"], v["live_raw_by_class"], v["cand_raw_by_class"], v["pair"], v["withheld_when_it_would_fire"]))
    L += ["", "C14 pair %s  chain parent unknown %s" % (c["c14"]["pair"], c["c14"]["chain_parent_unknown"]), "recovery normaliser: %s" % c["recovery_normaliser"]["per_family_runs"],
          "R017 modes: %s" % c["r017_modes"], "", "LIMITS"] + ["  - " + x for x in c["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="paired_replay")
    p.add_argument("--host", required=True)
    p.add_argument("--platform", default="linux", choices=("linux", "windows"))
    for k in ("base-events", "base-capture", "eval-events", "eval-capture"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--json", default="")
    p.add_argument("--text", default="")
    p.add_argument("--skip-detection", action="store_true")
    p.add_argument("--dport-sidecar", default="")
    p.add_argument("--expect-m40", default="")
    p.add_argument("--expect-a", default="")
    a = p.parse_args(argv)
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
