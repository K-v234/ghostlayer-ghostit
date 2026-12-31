"""M4.0a: (1) observational per-window behavioural score recording, (2) replay of the live detectors M4.0 left out. Offline, read-only, existing captures only.

  python3 -m model_pipeline.gie.live_replay_a --host H --platform P --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT

It runs the M4.0 layer unchanged (rules, C14, anchors, per-entity behavioural engine) and, in the same pass, the omitted detectors imported unchanged from detectors/
and detection/ransomware/: MITRE T1027, T1070, T1059, T1055, T1547, T1003, T1490 (per event), T1110 (auth_failure), T1105 (curl/wget exec), C9 memory-exploit, C20 exfiltration,
C21 internal fan-out, C15 event ransomware, C15 EMA, C14 DoH, C14 DNS. The M4.0 result must reproduce its own digest (reported as m40_digest) - the instrumentation changes nothing.
Score recording is observation only: it wraps the entity/population/forest scorers (same arguments, same return values) and uses the engine's own tap hook; scoring, training,
baseline updates, event order and alerts are untouched (tested). A detector whose telemetry is absent from the export is reported as NO TELEMETRY / UNSCORABLE, never as benign;
a detector that cannot run offline without changing live code or reading files is reported as BLOCKED and is not worked around. Test-split captures are refused (as in M4.0)."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import logging
import sys
import tempfile
import time
import types
from collections import Counter, defaultdict

from model_pipeline.gie import capture as C
from model_pipeline.gie import family_eval as F
from model_pipeline.gie import live_replay as R

BINS = 20
M40_KEYS = ("families", "per_rule_by_family", "runs", "benign_eval", "baseline_pass")
STATIC_STATUS = {
    "C10_identity_pass_the_hash": "UNSCORABLE: needs the account (uid); the export has no uid (filling 0 would alert on every shell)",
    "C10_identity_impossible_travel": "UNSCORABLE: needs source_ip; the export has none",
    "C14_JA4": "checked for telemetry only: runs only when tls_client_hello rows exist; it also needs the known-C2 hash file under ~/ghostlayer (not read offline)",
    "C15_entropy_monitor": "BLOCKED: reads file contents on disk from a background thread; cannot be replayed from stored events without live code or new telemetry",
    "C19_LKRG": "UNSCORABLE: needs type kernel_integrity with a score >= 80; the export has no score",
    "C14_DoH_checks_1_and_3": "BLOCKED by the live engine itself: needs payload size, not captured (live runs check 2 only)",
}
NOT_REPLAYED_A = ["alert correlator / chain tracker / cortex fusion (fusion, not a detector)", "gateway/pipeline thresholds and suppression policy", "shadow SNN / ONNX shadow models (not the live path)",
                  "dedicated ransomware lane and entropy monitor (see BLOCKED)", "everything in STATIC_STATUS that is not marked as run"]
LIMITS_A = ["Detector inputs are the stored export rows: no uid, exe path, flags, source_ip, dport, score. Fields the live wire event carries and the export lacks are listed per detector.",
            "Time is event time through the same virtual clock; detectors keyed on wall time were given that clock (their time module is swapped for the replay and restored).",
            "Detector hits are stored once per second per (detector, program, tree); raw counts are kept. Incidents merge within 60 s (same behaviour counted once).",
            "A hit inside a run period but outside the runner's process tree is coincidental background, not an attack detection; only tree-attributed hits count as detections.",
            "Benign time is the declared benign runs of the evaluation capture (about 70 minutes on each platform); per-day figures are extrapolations, not measurements.",
            "Windows and Linux are one physical machine; results are not pooled and not an independence claim. Lab traffic written by us."]


def _patch_time(mod, saved):
    if hasattr(mod, "time"):
        saved.append((mod, mod.time))
        mod.time = types.SimpleNamespace(time=R.Clock.now, monotonic=R.Clock.now, sleep=lambda s: None, strftime=time.strftime, gmtime=time.gmtime, localtime=time.localtime)


# ------------------------------------------------------------------ score recording (observation only)
class ScoreRecorder:
    """Plugged into the engine's own shadow-tap hook (note/add) and wrapping the scorers without altering a value. Rows are kept for windows inside attack runs;
    every other window only enters a histogram."""

    def __init__(self, layer):
        self.layer, self.eng = layer, layer.eng
        self.stage, self.rows = {}, []
        self.hist = defaultdict(Counter)
        self.phase, self.periods = "baseline", []
        self.counts = Counter()
        self._restore = []

    def install(self):
        from importlib import import_module
        base = import_module("ghost_beh_replay.baseline").EntityBaseline
        rec = self
        o_ent, o_pop = base._entity_score, base._population_score

        def ent(s, fv):
            v = o_ent(s, fv)
            rec.stage["entity"] = v
            rec.stage["warm"] = sum(1 for t in s.trackers.values() if t.is_warmed_up)
            rec.stage["trackers"] = len(s.trackers)
            return v

        def pop(s, fv):
            v = o_pop(s, fv)
            rec.stage["pop"] = v
            return v
        base._entity_score, base._population_score = ent, pop
        self._restore.append((base, "_entity_score", o_ent))
        self._restore.append((base, "_population_score", o_pop))
        f = self.eng._iso_forest
        o_sp = f.score_primary

        def sp(fv):
            v = o_sp(fv)
            rec.stage["iso"] = v
            rec.stage["forest_trained"] = f.model is not None
            rec.stage["forest_samples"] = len(f.training_data)
            return v
        f.score_primary = sp
        self.eng._shadow_tap = self                              # the engine's own observation hook: add() and note() only

    def uninstall(self):
        for obj, name, orig in self._restore:
            setattr(obj, name, orig)
        self._restore = []

    # engine hook API (ShadowTap): add() per event, note() per scored window
    def add(self, entity_id, event):
        return None

    def note(self, entity_id, final, anomalous):
        st, self.stage = self.stage, {}
        ts = R.Clock.t - (self.layer._shift or 0.0)
        self.counts["windows"] += 1
        src = "model" if st else "cade"
        if not st:
            self.counts["cade_windows"] += 1
        iso = st.get("iso", 0.0)
        if st and iso <= 0:
            self.counts["forest_zero"] += 1                     # untrained forest scores 0: the blend is then the baseline score alone
        if st and st.get("warm", 0) == 0:
            self.counts["no_warm_features"] += 1
        p = R._label_of(ts, self.periods) if self.phase == "eval" else None
        grp = "baseline" if self.phase == "baseline" else ("eval_benign" if p and p["label"] == "benign" else ("eval_attack" if p and p["label"] == "malicious" else "eval_other"))
        b = min(int(final * BINS), BINS - 1) if final >= 0 else 0
        self.hist[grp][b] += 1
        for t in (0.5, 0.65, 0.85):
            if final >= t:
                self.counts["%s>=%s" % (grp, t)] += 1
        if grp == "eval_attack":
            self.rows.append({"run": p["run_id"], "entity": entity_id, "final": round(final, 4), "entity_s": round(st.get("entity", -1.0), 4), "pop_s": round(st.get("pop", -1.0), 4),
                              "iso": round(iso, 4), "warm": st.get("warm", -1), "trackers": st.get("trackers", -1), "forest_trained": st.get("forest_trained"),
                              "forest_n": st.get("forest_samples", -1), "source": src, "crossed": [t for t in (0.65, 0.85) if final >= t]})


def score_tables(rec, tree_comms, per, platform):
    """Per attack family: how close the live blend came on windows of programs in the runner's tree (attack-attributed) vs other programs (background)."""
    runs = [p for p in per if p["kind"] == "run" and p["label"] == "malicious"]
    by_run = defaultdict(list)
    for r in rec.rows:
        by_run[r["run"]].append(r)
    fam = defaultdict(lambda: {"runs": 0, "runs_with_tree_windows": 0, "tree_max": [], "other_max": [], "tree_ge_0.5": 0, "tree_ge_0.65": 0, "other_ge_0.65": 0})
    detail = []
    for p in runs:
        rid = p["run_id"]
        comms = tree_comms.get(rid, set())
        rows = by_run.get(rid, [])
        tree = [r for r in rows if r["entity"].split(":")[-2] in comms]
        other = [r for r in rows if r["entity"].split(":")[-2] not in comms]
        f = fam[p["family"]]
        f["runs"] += 1
        f["runs_with_tree_windows"] += bool(tree)
        tm = max([r["final"] for r in tree] + [-1])
        om = max([r["final"] for r in other] + [-1])
        f["tree_max"].append(tm)
        f["other_max"].append(om)
        f["tree_ge_0.5"] += tm >= 0.5
        f["tree_ge_0.65"] += tm >= 0.65
        f["other_ge_0.65"] += om >= 0.65
        best = max(tree, key=lambda r: r["final"]) if tree else None
        detail.append({"run_id": rid, "family": p["family"], "tree_programs": sorted(comms)[:8], "tree_windows": len(tree), "other_windows": len(other), "tree_max": tm, "other_max": om, "best_tree_window": best})
    out = {}
    for k, f in fam.items():
        tm = sorted(x for x in f["tree_max"] if x >= 0)
        out[k] = {"runs": f["runs"], "runs_with_tree_windows": f["runs_with_tree_windows"], "tree_max_median": tm[len(tm) // 2] if tm else None, "tree_max_best": tm[-1] if tm else None,
                  "runs_tree_ge_0.5": f["tree_ge_0.5"], "runs_tree_ge_0.65": f["tree_ge_0.65"], "runs_other_ge_0.65": f["other_ge_0.65"]}
    return {"per_family": out, "per_run": detail, "histograms": {g: {str(b): n for b, n in sorted(h.items())} for g, h in rec.hist.items()}, "bins": BINS,
            "counts": dict(rec.counts), "rows_kept": len(rec.rows), "note": "final score = 0.7*combined + 0.3*iso when the forest is trained (iso>0), else combined (0.6 entity + 0.4 population). Live thresholds 0.65 / 0.85; 0.5 is a diagnostic only."}


# ------------------------------------------------------------------ the omitted detectors, unchanged
class DetectorSet:
    def __init__(self, tmp):
        R.load_live(tmp)
        imp = importlib.import_module
        self.mg = imp("detectors.mitre_gap_detectors")
        mx, ex, fo, rw = (imp("detectors.memory_exploit_detector"), imp("detectors.exfiltration_detector"), imp("detectors.internal_fanout_detector"), imp("detectors.ransomware_event_detector"))
        dns, doh = imp("detectors.dns_analyzer"), imp("detectors.doh_analyzer")
        self.ema_mod = R._load_spec("ghost_replay_ema", "detection/ransomware/ema_detector.py")
        self.saved = []
        for m in (mx, ex, fo, rw, dns, doh, self.ema_mod):
            _patch_time(m, self.saved)
        self.mx_types, self.ex_types, self.rw_w, self.rw_r = mx.EXEC_EVENT_TYPES, ex.FILE_TYPES, rw._WRITE, rw._RENAME
        self.mx, self.ex, self.fo, self.rw = mx.MemoryExploitDetector(), ex.ExfiltrationDetector(), fo.InternalFanoutDetector(), rw.EventRansomwareDetector()
        self.dns, self.doh, self.flow, self.whitelist = dns.DNSAnalyzer(), doh.DoHBehavioralAnalyzer(), doh.NetworkFlow, doh.DOH_WHITELIST
        self.ema = self.ema_mod.RansomwareEMADetector()
        self.hits, self.executed, self.eligible, self.raw = [], Counter(), Counter(), Counter()
        self.extra = []                                         # (type, args, file) per stored hit, same index as self.hits
        self.t1110 = {}
        self._sec, self._seen = None, set()
        self.telemetry = Counter()                        # presence of the event types some detectors need
        for name in ("MITRE_T1110", "MITRE_T1105", "C14_DOH", "C14_DNS"):
            self.executed[name] += 0                      # listed in the report even when no event reaches them

    def close(self):
        for m, t in reversed(self.saved):
            m.time = t
        self.saved = []

    def _hit(self, rule, e, tree, detail):
        self.raw[rule] += 1
        sec = int(e["ts"])
        if sec != self._sec:
            self._sec, self._seen = sec, set()
        k = (rule, e.get("comm", ""), tree)
        if k in self._seen:
            return
        self._seen.add(k)
        self.hits.append(R.Hit("det", rule, e, tree, str(detail)[:120]))
        self.extra.append((str(e.get("type", "")), str(e.get("args", ""))[:80], str(e.get("file", ""))[:80]))

    EMA_TYPES = ("write", "file_write", "unlink", "file_delete", "file_rename")   # event types the EMA detector counts besides `open` with flags (ema_detector._update_counters)

    def _run(self, name, eligible, fn):
        self.executed[name] += 1
        if eligible:
            self.eligible[name] += 1
        return fn()

    def feed(self, e, tree):
        et, comm, args, file_ = e["type"], e["comm"], e["args"], e["file"]
        now = R.Clock.t
        self.telemetry[et] += 1
        cmd = comm + " " + args
        mg = self.mg
        for name, fn, ok in (("MITRE_T1027", lambda: mg.check_t1027_obfuscated_execution(comm, args), bool(args)), ("MITRE_T1070", lambda: mg.check_t1070_indicator_removal(cmd), bool(args)),
                             ("MITRE_T1059", lambda: mg.check_t1059_command_interpreter_abuse(cmd), bool(args)), ("MITRE_T1055", lambda: mg.check_t1055_process_injection(cmd), bool(args)),
                             ("MITRE_T1547", lambda: mg.check_t1547_persistence(file_), bool(file_)), ("MITRE_T1003", lambda: mg.check_t1003_credential_dumping(cmd, comm), bool(args)),
                             ("MITRE_T1490", lambda: mg.check_t1490_inhibit_recovery(cmd), bool(args))):
            m = self._run(name, ok, fn)
            if m:
                self._hit(name, e, tree, m.reason)
        a = self._run("C9_MEMORY_EXPLOIT", et in self.mx_types, lambda: self.mx.check_event(e, now=now))
        if a:
            self._hit("C9_MEMORY_EXPLOIT", e, tree, a.reason)
        if et == "auth_failure":
            src = e.get("daddr") or "unknown"
            h = self.t1110.setdefault((e["machine_id"], src), [])
            h.append(now)
            h[:] = [t for t in h if now - t <= mg.T1110_WINDOW_SEC]
            m = self._run("MITRE_T1110", True, lambda: mg.check_t1110_brute_force(len(h), mg.T1110_WINDOW_SEC))
            if m:
                self._hit("MITRE_T1110", e, tree, m.reason)
                h.clear()
        if et in ("exec", "process_exec") and comm in ("curl", "wget"):
            toks, dest = args.split(), ""
            for i, t in enumerate(toks):
                if t in ("-o", "-O", "--output") and i + 1 < len(toks):
                    dest = toks[i + 1]
                    break
            m = self._run("MITRE_T1105", bool(dest), lambda: mg.check_t1105_ingress_tool_transfer(comm, "", dest))
            if m:
                self._hit("MITRE_T1105", e, tree, m.reason)
        if e.get("daddr") in self.whitelist:
            d = self._run("C14_DOH", True, lambda: self.doh.analyze(self.flow(src_ip="", dst_ip=e["daddr"], dst_port=int(e.get("dport", 0) or 0))))
            if d:
                self._hit("C14_DOH", e, tree, d.reason)
        if et == "dns_query" and file_:
            d = self._run("C14_DNS", True, lambda: self.dns.analyze_query(file_))
            if d:
                self._hit("C14_DNS", e, tree, d.reason)
        if et == "tls_client_hello" and file_:
            self.eligible["C14_JA4"] += 1                       # telemetry presence only; see STATIC_STATUS
        if et == "kernel_integrity":
            self.eligible["C19_LKRG"] += 1
        x = self._run("C20_EXFILTRATION", et in self.ex_types, lambda: self.ex.check_event(e, now=now))
        if x:
            self._hit("C20_EXFILTRATION", e, tree, "%s files" % getattr(x, "distinct_files", "?"))
        f = self._run("C21_INTERNAL_FANOUT", et == "connect", lambda: self.fo.check_event(e, now=now))
        if f:
            self._hit("C21_INTERNAL_FANOUT", e, tree, "%s peers" % getattr(f, "peers", "?"))
        r = self._run("C15_EVT_RANSOMWARE", et in self.rw_w or et in self.rw_r, lambda: self.rw.check_event(e, now=now))
        if r:
            self._hit("C15_EVT_RANSOMWARE", e, tree, "%s files" % getattr(r, "files", "?"))
        em = self._run("C15_EMA", (et == "open" and bool(e.get("flags"))) or et in self.EMA_TYPES, lambda: self.ema.process_event(e))
        if em:
            self._hit("C15_EMA", e, tree, getattr(em, "trigger", ""))


def detector_tables(per, hits, det, platform):
    attack = [p for p in per if p["kind"] == "run" and p["label"] == "malicious"]
    benign = [p for p in per if p["label"] == "benign"]
    rules = sorted({h.rule for h in hits} | set(det.executed))
    out = {}

    def inside(ts, p):
        return p["start"] <= ts <= p["end"]
    for rule in rules:
        hs = [h for h in hits if h.rule == rule]
        fam = {}
        for fm in sorted({p["family"] for p in attack}):
            rs = [p for p in attack if p["family"] == fm]
            anyk = sum(any(inside(h.ts, p) for h in hs) for p in rs)
            treek = sum(any(inside(h.ts, p) and h.tree for h in hs) for p in rs)
            lat = [min(h.ts for h in hs if inside(h.ts, p) and h.tree) - p["start"] for p in rs if any(inside(h.ts, p) and h.tree for h in hs)]
            fam[fm] = {"runs": len(rs), "attack_attributed_runs": treek, "wilson95": R._wilson(treek, len(rs)), "coincidental_only_runs": anyk - sum(1 for p in rs if any(inside(h.ts, p) and h.tree for h in hs)),
                       "median_latency_s": round(sorted(lat)[len(lat) // 2], 1) if lat else None}
        fb = [h for h in hs if any(inside(h.ts, p) for p in benign)]
        span = sum(p["end"] - p["start"] for p in benign)
        inc = R._incidents([(h.rule + ":" + h.comm, h.ts) for h in fb])
        ex, el = det.executed.get(rule, 0), det.eligible.get(rule, 0)
        status = "RAN with eligible telemetry" if el else ("RAN, no event passed its input gate (NO TELEMETRY)" if ex else "NOT EXECUTED")
        ex_by = {id(h): x for h, x in zip(det.hits, det.extra)}
        grp = {}
        for h in hs:
            ap = next((p for p in attack if inside(h.ts, p)), None)
            bp = None if ap else R._label_of(h.ts, benign)
            where = ("attack:" + ap["family"]) if ap else (("benign:" + bp["scenario_id"]) if bp else "outside runs")
            t, a, f = ex_by.get(id(h), ("", "", ""))
            g = grp.setdefault((where, bool(h.tree), h.comm, t, str(h.detail)[:60]), [0, a, f])
            g[0] += 1
        top = sorted(grp.items(), key=lambda kv: (0 if kv[0][0].startswith("attack") and kv[0][1] else 1, -kv[1][0]))[:10]
        matched = [{"where": k[0], "in_runner_tree": k[1], "comm": k[2], "type": k[3], "reason": k[4], "stored_hits": v[0], "example_args": v[1], "example_file": v[2]} for k, v in top]
        out[rule] = {"status": status, "matched": matched, "executed_calls": ex, "eligible_events": el, "stored_hits": len(hs), "raw_hits": det.raw.get(rule, 0), "per_family": fam,
                     "benign_hits": len(fb), "benign_incidents": inc, "benign_incidents_per_day_extrapolated": round(inc * 86400.0 / span, 1) if span else None,
                     "benign_workloads": dict(Counter(R._label_of(h.ts, benign)["scenario_id"] for h in fb))}
    return out


# ------------------------------------------------------------------ run
class ReplayA(R.Layer):
    def __init__(self, tmp):
        super().__init__(tmp)
        self.det = DetectorSet(tmp)
        self.rec = ScoreRecorder(self)
        self.rec.install()
        self.tree_comms, self.cur = defaultdict(set), []

    def set_periods(self, per, phase):
        self.cur, self.rec.periods, self.rec.phase = per, per, phase

    def feed(self, e, tree):
        super().feed(e, tree)
        self.det.feed(e, tree)
        if tree and self.rec.phase == "eval":
            p = R._label_of(e["ts"], self.cur)
            if p and p["kind"] == "run":
                self.tree_comms[p["run_id"]].add(e["comm"])

    def close_all(self):
        self.rec.uninstall()
        self.det.close()


def replay_a(layer, events_path, capture_path, host, platform, phase):
    per = F._periods(capture_path, host)
    R.check_no_test_split(per, platform)
    root = next((p["pid"] for p in per if p.get("pid")), None)
    tree = F.Tree(root)
    lo, hi = F._span(per)
    layer.begin_stream()
    layer.set_periods(per, phase)
    for e in F.iter_events(events_path, host, dedup_window=500000):
        if e["ts"] < lo - 60 or e["ts"] > hi + 60:
            continue
        layer.feed(R.to_live(e, platform), tree.member(e))
    layer.close()
    return per


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def run(a):
    tmp = tempfile.mkdtemp(prefix="live_replay_a_")
    layer = ReplayA(tmp)
    logging.disable(logging.CRITICAL)                      # the live detectors log every warning they raise; a 15 M-event replay must not flood the output (alerts are still returned)
    try:
        base_per = F._periods(a.base_capture, a.host)
        F.check_independent([x for x in base_per if x["label"] == "benign"], F._periods(a.eval_capture, a.host), a.base_capture, a.eval_capture)
        bper = replay_a(layer, a.base_events, a.base_capture, a.host, a.platform, "baseline")
        base_hits, base_beh = list(layer.hits), list(layer.beh)
        base_det = list(layer.det.hits)
        layer.hits, layer.beh, layer.det.hits = [], [], []
        eper = replay_a(layer, a.eval_events, a.eval_capture, a.host, a.platform, "eval")
        hits, beh = list(layer.hits), list(layer.beh)
        bspan = sum(p["end"] - p["start"] for p in bper if p["label"] == "benign")
        m40 = R.summarise(eper, hits, beh, base_hits, base_beh, bspan, a.platform)
        det = detector_tables(eper, layer.det.hits, layer.det, a.platform)
        base_det_counts = dict(Counter(h.rule for h in base_det))
        scores = score_tables(layer.rec, layer.tree_comms, eper, a.platform)
        telemetry = dict(layer.det.telemetry)
        stats = dict(layer.stats)
    finally:
        logging.disable(logging.NOTSET)
        layer.close_all()
    res = {"m40_digest": _digest({k: m40[k] for k in M40_KEYS}), "detectors": det, "baseline_detector_hits": base_det_counts, "scores": scores, "static_status": STATIC_STATUS,
           "telemetry_event_types": dict(sorted(telemetry.items(), key=lambda kv: -kv[1])[:40]), "engine": stats,
           "meta": {"host": a.host, "platform": a.platform, "code_sha": R._git_sha(), "base_events": R._sha(a.base_events), "eval_events": R._sha(a.eval_events), "base_capture": R._sha(a.base_capture),
                    "eval_capture": R._sha(a.eval_capture)},
           "not_replayed": NOT_REPLAYED_A, "limits": LIMITS_A, "m40_runs": m40["runs"], "m40_families": m40["families"]}
    res["digest_a"] = _digest({k: res[k] for k in ("detectors", "baseline_detector_hits", "scores", "telemetry_event_types")})
    return res


def render(r):
    L = ["M4.0a  %s (%s)  code %s  digest_a %s  m40_digest %s (must equal the M4.0 digest)" % (r["meta"]["host"], r["meta"]["platform"], r["meta"]["code_sha"][:10], r["digest_a"], r["m40_digest"]), ""]
    L.append("DETECTORS (attack-attributed = hit in the runner's process tree; coincidental = in the run period but not in the tree)")
    for rule, d in sorted(r["detectors"].items()):
        L.append("  %-22s %s  calls %d eligible %d stored %d raw %d  benign hits %d incidents %d (~%s/day)" % (rule, d["status"], d["executed_calls"], d["eligible_events"], d["stored_hits"], d["raw_hits"], d["benign_hits"],
                                                                                                          d["benign_incidents"], d["benign_incidents_per_day_extrapolated"]))
        for fm, f in d["per_family"].items():
            if f["attack_attributed_runs"] or f["coincidental_only_runs"]:
                L.append("      %-22s attack-attributed %d/%d %s  coincidental-only %d  median latency %ss" % (fm, f["attack_attributed_runs"], f["runs"], f["wilson95"], f["coincidental_only_runs"], f["median_latency_s"]))
        if d["benign_workloads"]:
            L.append("      benign workloads %s" % d["benign_workloads"])
        for m in d.get("matched", []):
            L.append("      matched %-26s tree=%-5s comm=%s type=%s x%d reason=%r args=%r file=%r" % (m["where"], m["in_runner_tree"], m["comm"], m["type"], m["stored_hits"], m["reason"], m["example_args"][:50], m["example_file"][:40]))
    L += ["", "baseline-pass detector hits (benign learning period): %s" % r["baseline_detector_hits"], "", "NOT RUN / BLOCKED / UNSCORABLE"]
    for k, v in r["static_status"].items():
        L.append("  %s: %s" % (k, v))
    s = r["scores"]
    L += ["", "BEHAVIOURAL SCORES (observation only). %s" % s["note"], "  counts %s  rows kept %d" % (s["counts"], s["rows_kept"]), "  per family (windows of programs in the runner's tree):"]
    for fm, f in sorted(s["per_family"].items()):
        L.append("    %-22s runs %d  with tree windows %d  tree max median %s best %s  runs>=0.5 %d  runs>=0.65 %d  (other programs >=0.65 in %d runs)" % (
            fm, f["runs"], f["runs_with_tree_windows"], f["tree_max_median"], f["tree_max_best"], f["runs_tree_ge_0.5"], f["runs_tree_ge_0.65"], f["runs_other_ge_0.65"]))
    for g, h in sorted(s["histograms"].items()):
        L.append("  histogram %-12s (bin = %.2f wide) %s" % (g, 1.0 / s["bins"], h))
    L += ["", "telemetry present (event types, top): %s" % r["telemetry_event_types"], "", "NOT REPLAYED: " + "; ".join(r["not_replayed"]), "", "LIMITS"] + ["  - " + x for x in r["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="live_replay_a")
    p.add_argument("--host", required=True)
    p.add_argument("--platform", default="linux", choices=("linux", "windows"))
    for k in ("base-events", "base-capture", "eval-events", "eval-capture"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--json", default="")
    p.add_argument("--text", default="")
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
