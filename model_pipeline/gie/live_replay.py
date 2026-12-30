"""M4.0: READ-ONLY replay of the ACTUAL live detection layer over existing lab captures. Changes no live code, rule, threshold, baseline or model file.

  python3 -m model_pipeline.gie.live_replay --host vm-test --platform linux \
      --base-events BASE/events.jsonl --base-capture BASE/capture.jsonl \
      --eval-events CAP/events.jsonl  --eval-capture CAP/capture.jsonl --json OUT.json --text OUT.txt

What runs (the real classes, imported unchanged from detection/ and detectors/):
  rules      detection/rules.py  check_event (R001-R018, first match wins) and check_sequence (R009-R011, per scope+pid group over one fetch batch)
  C14        detectors/lolbin_detector.py  check_process_chain (scoped pid->comm cache, as engine._analyze_event) and check_event (15 command-line patterns)
  anchors    detection/behavioral/anchors.py  AnchorChecker (universal invariants) -- reached through the real engine below
  behaviour  detection/behavioral/engine.py  BehavioralAIEngine.process_event: real feature window, real EntityBaseline, real GhostIsolationForest
             (sklearn, self-training inside the engine), real thresholds (alert 0.65, critical 0.85), real CADE.
What is different from a live run, all recorded in the report (LIMITS):
  * events come from the exported ClickHouse rows (no uid, path, flags; Linux-only fields absent) -- the stored form, not the wire form
  * time is the event time: a virtual clock replaces time.time for the window expiry; the forest trains synchronously at the same sample milestones
  * the engine's baseline directory and the forest's model path point to a temporary directory: nothing under ~/ghostlayer is read or written
  * the engine learns as it runs: baseline capture first, then the evaluation capture (live behaviour, including what it would absorb)
Not replayed (listed in the report): C9, C10, C15 lanes, JA4, DNS, exfil, ransomware EMA, cortex, correlator, chain tracker, mitre_gap detectors (T1490 ...).
The declared lab periods and the runner's process tree are used only AFTERWARDS to say which hits were attack. Refuses any capture that declares a test-split scenario."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import types
from collections import Counter, defaultdict

from model_pipeline.gie import capture as C
from model_pipeline.gie import family_eval as F

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ALERT, CRITICAL = 0.65, 0.85
BATCH_S = 5.0                  # assumed size of one live fetch batch for the sequence rules (the live batch size is not recorded in a capture)
PROGRAMS = ("vssadmin", "wbadmin", "bcdedit", "wmic", "certutil", "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
            "python", "python3", "curl", "bash", "sh", "nc", "ncat", "sudo", "su", "whoami", "hostname")
NOT_REPLAYED = ["C9 eBPF/ETW scorer", "C10 identity (pass-the-hash)", "C15 ransomware EMA and lane", "C19-C21", "JA4/TLS", "DNS analyser", "exfil detector",
                "mitre_gap detectors (T1027, T1070, T1059, T1055, T1547, T1003, T1490, T1110, T1105)", "cortex fusion", "alert correlator / chain tracker",
                "gateway/pipeline thresholds and suppression policy", "shadow SNN/ONNX shadow models (not the live path)"]
LIMITS = ["Events are the exported stored rows, not the wire form: uid, exe path and open flags are not in the export, so uid is 0 and path is the file field; "
          "invariants that need path/flags/uid (exec from /tmp, setuid) cannot fire from this export (UNSCORABLE, not benign).",
          "Time is event time with a virtual clock; the live engine uses wall time. Window boundaries therefore follow the capture, not the live poll rhythm.",
          "The sequence-rule batch size is an assumption (%.0f s of event time); the live batch size depends on the poll rhythm." % BATCH_S,
          "The forest trains synchronously at the live milestones; live training is asynchronous, so live scores can lag by a few windows.",
          "The engine keeps learning across the baseline and evaluation captures (as live). Below-threshold attack windows are absorbed.",
          "Attribution: an attack hit is a hit inside a declared run period; 'tree' hits are those whose event is in the runner's process tree; behavioural alerts "
          "are tree-attributed when their entity's program appears in the run's tree events. Windows and Linux are one physical machine: no independence claim.",
          "Lab data written by us: a measurement of the live layer on lab traffic, not a validation claim."]


# ------------------------------------------------------------------ loading the live code, unchanged
_MODS = {}


def _load_spec(name, rel):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


def load_live(tmp):
    """-> dict(rules, lolbin, beh_engine, beh_features, beh_forest). Persistence is pointed at `tmp` BEFORE import (env) or right after (module path)."""
    if _MODS:
        return _MODS
    os.environ["GHOST_BASELINE_DIR"] = os.path.join(tmp, "baselines")
    os.environ["GHOST_BASELINE_SAVE_INTERVAL_S"] = "1e12"
    os.environ.setdefault("GHOST_INTERNAL_SECRET", "replay-only")
    os.environ["GHOST_MODEL_HMAC_KEY_FILE"] = os.path.join(tmp, "model_hmac.key")      # the forest signs what it saves: never touch ~/.ghostit
    pkg = types.ModuleType("ghost_beh_replay")
    pkg.__path__ = [os.path.join(ROOT, "detection", "behavioral")]
    sys.modules["ghost_beh_replay"] = pkg
    eng = importlib.import_module("ghost_beh_replay.engine")
    forest = importlib.import_module("ghost_beh_replay.isolation_forest")
    feats = importlib.import_module("ghost_beh_replay.features")
    forest.MODEL_PATH = os.path.join(tmp, "models", "isolation_forest.pkl")
    sys.path.insert(0, ROOT)
    _MODS.update(rules=_load_spec("ghost_replay_rules", "detection/rules.py"),
                 lolbin=_load_spec("ghost_replay_lolbin", "detectors/lolbin_detector.py"),
                 beh_engine=eng, beh_features=feats, beh_forest=forest)
    return _MODS


class Clock:
    t = 0.0

    @classmethod
    def now(cls):
        return cls.t


class SyncForest:
    """Mixin used by build_engine: train in the calling thread so a replay is deterministic."""


def build_engine(tmp):
    """The real BehavioralAIEngine, built without its __init__ (which starts daemon threads and reads ~/ghostlayer); same fields, same methods."""
    m = load_live(tmp)
    E = m["beh_engine"]
    eng = E.BehavioralAIEngine.__new__(E.BehavioralAIEngine)
    eng.pipeline_host, eng.pipeline_port, eng._tcp_forward, eng.alert_sink = "127.0.0.1", 0, False, None
    eng.window_sec, eng._shadow_tap = 15.0, None
    eng._windows, eng._baselines, eng._checkers, eng._cade, eng._ident = {}, {}, {}, {}, {}
    import threading
    eng._lock = threading.Lock()
    eng._iso_forest = m["beh_forest"].GhostIsolationForest()
    eng._iso_forest.train_async = eng._iso_forest.train        # synchronous, same milestones
    eng._iso_forest._save = lambda: None                        # the trained model stays in memory
    eng.stats_unlearned = 0
    eng._forward = lambda alert: None                          # nothing leaves the process

    base = m["beh_features"].FeatureWindow

    class VirtualWindow(base):                                  # window start follows the event clock
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.window_start = Clock.now()
    E.FeatureWindow = VirtualWindow
    m["beh_features"].time = types.SimpleNamespace(time=Clock.now, monotonic=time.monotonic)
    return eng


# ------------------------------------------------------------------ export row -> live event dict
def to_live(e, platform):
    typ = e.get("type") or ""
    comm = e.get("comm") or ""
    args = e.get("args") or ""
    file_ = e.get("file") or ""
    d = {"id": e.get("event_uuid") or "", "type": typ, "comm": comm, "args": args, "file": file_, "path": file_ if typ not in ("connect", "net_connect") else "",
         "pid": F._int(e.get("pid")), "ppid": F._int(e.get("ppid")), "uid": 0, "machine_id": e.get("machine_id") or e.get("host") or "", "ts": e["ts"],
         "coalesced": e.get("coalesced") or 1, "flags": e.get("flags") or 0}
    if typ in ("connect", "net_connect"):
        d["daddr"] = e.get("daddr") or file_.split(":")[0]
        try:
            d["dport"] = int(e.get("dport") or file_.rsplit(":", 1)[1])
        except Exception:
            d["dport"] = 0
    return d


def _scope(e):
    return (str(e.get("customer_id") or ""), str(e.get("machine_id") or ""), str(e.get("boot_id") or ""))


# ------------------------------------------------------------------ one stream through the live layer
class Hit:
    __slots__ = ("kind", "rule", "ts", "comm", "pid", "tree", "detail")

    def __init__(self, kind, rule, ev, tree, detail=""):
        self.kind, self.rule, self.ts, self.comm, self.pid, self.tree, self.detail = kind, rule, ev["ts"], ev.get("comm", ""), ev.get("pid", 0), tree, detail


class Light:
    """What the report needs from a BehavioralAlert; the alert object itself (feature dicts, rationale text) is not kept."""
    __slots__ = ("entity_id", "source", "invariant_name", "score")

    def __init__(self, b):
        self.entity_id, self.source, self.invariant_name, self.score = b.entity_id, b.source, b.invariant_name, b.score


def rss_mb():
    try:
        with open("/proc/self/statm") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") // (1 << 20)
    except Exception:
        return 0


class Layer:
    """The live per-event stack in the order of engine._analyze_event (rules, C14 chain, C14 cmdline, behaviour) plus the batched sequence rules."""

    def __init__(self, tmp):
        self.m = load_live(tmp)
        self.rules, self.lol = self.m["rules"], self.m["lolbin"].LOLBinDetector()
        self.eng = build_engine(tmp)
        self.cache = {}
        self.hits, self.beh = [], []
        self.stats = Counter()
        self._sec, self._seen = None, set()
        self.max_rss_mb = 0
        self._shift = None
        self.rss_limit_mb = int(os.environ.get("GHOST_REPLAY_RSS_LIMIT_MB", "2000"))
        self._batch, self._batch_end = [], None
        self.rules._R014_SEEN.clear()

    def begin_stream(self):
        """A new capture starts. Captures were recorded on different days, so the evaluation capture can be OLDER than the baseline: the replay clock must never run
        backwards (engine windows would never expire and the sequence batch would never flush). The clock continues one hour after where it stopped; event
        timestamps used for attribution stay the original ones."""
        self._flush_batch()
        self._batch_end, self._shift = None, None

    def _add_hit(self, h):
        """The same behaviour is stored once per second (kind, rule, program, tree): raw counts stay in stats, memory stays bounded."""
        self.stats["raw_hits"] += 1
        sec = int(h.ts)
        if sec != self._sec:
            self._sec, self._seen = sec, set()
        k = (h.kind, h.rule, h.comm, h.tree)
        if k in self._seen:
            return
        self._seen.add(k)
        self.hits.append(h)

    def _flush_batch(self):
        groups = defaultdict(list)
        for e, tr in self._batch:
            if e.get("pid"):
                groups[_scope(e) + (e["pid"],)].append((e, tr))
        for g in groups.values():
            if len(g) < 2:
                continue
            g.sort(key=lambda x: x[0]["ts"])
            for d in self.rules.check_sequence([x[0] for x in g]):
                self._add_hit(Hit("seq", d.rule_id, g[-1][0], any(x[1] for x in g), d.title))
        self._batch = []

    def feed(self, e, tree):
        self.stats["events"] += 1
        if self.stats["events"] % 500000 == 0:
            self.max_rss_mb = max(self.max_rss_mb, rss_mb())
            print("progress: %d events, rss %d MB, entities %d, batch %d, stored hits %d (raw %d), behaviour alerts %d" % (self.stats["events"], rss_mb(), len(self.eng._windows), len(self._batch), len(self.hits), self.stats["raw_hits"], len(self.beh)), file=sys.stderr, flush=True)
            if self.rss_limit_mb and rss_mb() > self.rss_limit_mb:
                raise MemoryError("replay stopped by its own guard: rss %d MB above the limit %d MB (nothing is written)" % (rss_mb(), self.rss_limit_mb))
        if self._shift is None:
            self._shift = max(Clock.t + 3600.0 - e["ts"], 0.0) if Clock.t else 0.0
        Clock.t = e["ts"] + self._shift
        if self._batch_end is None:
            self._batch_end = e["ts"] + BATCH_S
        if e["ts"] >= self._batch_end:
            self._flush_batch()
            self._batch_end = e["ts"] + BATCH_S
        self._batch.append((e, tree))
        pid, comm = e.get("pid", 0), e.get("comm", "")
        if pid and comm:
            if len(self.cache) >= 200000:
                for k in list(self.cache)[:20000]:
                    del self.cache[k]
            self.cache[_scope(e) + (pid,)] = comm
        d = self.rules.check_event(e)
        if d:
            self._add_hit(Hit("rule", d.rule_id, e, tree, d.title))
        parent = self.cache.get(_scope(e) + (e.get("ppid", 0),), "")
        if parent and comm:
            a = self.lol.check_process_chain(parent, comm)
            if a:
                self._add_hit(Hit("c14chain", "C14_CHAIN", e, tree, a.pattern))
            elif e.get("ppid"):
                self.stats["chain_checked"] += 1
        elif e.get("ppid"):
            self.stats["chain_parent_unknown"] += 1       # UNSCORABLE: the parent never appeared in this capture
        a = self.lol.check_event(e)
        if a:
            self._add_hit(Hit("c14cmd", "C14_LOLBIN", e, tree, a.technique))
        b = self.eng.process_event(e)
        if b is not None:
            self.beh.append((e["ts"], Light(b), tree))

    def close(self):
        self._flush_batch()


# ------------------------------------------------------------------ driving captures
def check_no_test_split(per, platform):
    for p in per:
        if F.meta(p["scenario_id"], p.get("platform") or platform)[2] == "test" or str(p["scenario_id"]).endswith("_t"):
            raise C.CaptureError("capture declares a test-split scenario (%s): M4.0 never reads the untouched test split" % p["scenario_id"])


def _label_of(ts, per):
    for p in per:
        if p["start"] <= ts <= p["end"]:
            return p
    return None


def replay(layer, events_path, capture_path, host, platform, shapes):
    """Feed every event of the capture in time order. -> (periods, list of (event, period or None, tree_member))."""
    per = F._periods(capture_path, host)
    check_no_test_split(per, platform)
    root = next((p["pid"] for p in per if p.get("pid")), None)
    tree = F.Tree(root)
    lo, hi = F._span(per)
    layer.begin_stream()
    for e in F.iter_events(events_path, host, dedup_window=500000):
        if e["ts"] < lo - 60 or e["ts"] > hi + 60:
            continue
        inside = tree.member(e)
        live = to_live(e, platform)
        p = _label_of(e["ts"], per)
        layer.feed(live, inside)
        shapes.add(live, p)
    layer.close()
    return per


# ------------------------------------------------------------------ results
def _incidents(items, gap=60.0):
    """items: [(key, ts)] -> number of incidents (same key within gap seconds merges)."""
    n, last = 0, {}
    for k, t in sorted(items, key=lambda x: (str(x[0]), x[1])):
        if k not in last or t - last[k] > gap:
            n += 1
        last[k] = t
    return n


def _wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5)
    return (round((c - r) / d, 3), round((c + r) / d, 3))


def summarise(per, hits, beh, base_hits, base_beh, base_span_s, platform):
    """Per-run and per-family result tables from hits (rules, C14) and behavioural alerts, eval capture only."""
    runs = [p for p in per if p["kind"] == "run"]
    attack = [p for p in runs if p["label"] == "malicious"]
    benign = [p for p in per if p["label"] == "benign"]

    def in_run(ts, p):
        return p["start"] <= ts <= p["end"]

    families = defaultdict(lambda: {"runs": 0, "rule": 0, "rule_tree": 0, "c14": 0, "anchor": 0, "behaviour_any": 0, "behaviour_ml": 0, "latency": []})
    per_rule = defaultdict(lambda: defaultdict(lambda: {"runs": 0, "hit_runs": 0, "tree_hit_runs": 0}))
    runtab = []
    for p in attack:
        fam = "%s/%s" % (p["family"], F.meta(p["scenario_id"], platform)[1])
        f = families[p["family"]]
        f["runs"] += 1
        hs = [h for h in hits if in_run(h.ts, p)]
        bs = [(ts, b, tr) for ts, b, tr in beh if in_run(ts, p)]
        rule = [h for h in hs if h.kind in ("rule", "seq")]
        c14 = [h for h in hs if h.kind in ("c14chain", "c14cmd")]
        anc = [b for _, b, _ in bs if b.source == "invariant"]
        ml = [b for _, b, _ in bs if b.source != "invariant"]
        f["rule"] += bool(rule)
        f["rule_tree"] += any(h.tree for h in rule)
        f["c14"] += bool(c14)
        f["anchor"] += bool(anc)
        f["behaviour_any"] += bool(bs)
        f["behaviour_ml"] += bool(ml)
        first = [h.ts for h in hs] + [ts for ts, _, _ in bs]
        lat = (min(first) - p["start"]) if first else None
        if lat is not None:
            f["latency"].append(round(lat, 1))
        for h in hs:
            pr = per_rule[p["family"]][h.kind + ":" + h.rule]
            pr.setdefault("_runs", set()).add(p["run_id"])
            if h.tree:
                pr.setdefault("_tree", set()).add(p["run_id"])
        runtab.append({"run_id": p["run_id"], "scenario": p["scenario_id"], "family": p["family"], "rules": sorted({h.rule for h in rule}),
                       "c14": sorted({h.rule + ":" + h.detail for h in c14}), "anchors": sorted({b.invariant_name for b in anc}),
                       "behaviour_ml_alerts": len(ml), "behaviour_max_score": round(max([b.score for _, b, _ in bs] + [0]), 3), "first_hit_s": None if lat is None else round(lat, 1)})
    per_rule_out = {}
    for fam, d in per_rule.items():
        n = families[fam]["runs"]
        per_rule_out[fam] = {k: {"hit_runs": len(v.get("_runs", ())), "tree_hit_runs": len(v.get("_tree", ())), "runs": n} for k, v in d.items()}
    fam_out = {}
    for fam, f in families.items():
        n = f["runs"]
        fam_out[fam] = {"runs": n, **{k: {"k": f[k], "wilson95": _wilson(f[k], n)} for k in ("rule", "rule_tree", "c14", "anchor", "behaviour_any", "behaviour_ml")},
                        "median_latency_s": sorted(f["latency"])[len(f["latency"]) // 2] if f["latency"] else None}

    # false incidents on benign time (declared benign runs + baseline-labelled periods of the eval capture), per day
    ben_span = sum(p["end"] - p["start"] for p in benign)
    fh = [h for h in hits if any(in_run(h.ts, p) for p in benign)]
    fb = [(ts, b) for ts, b, _ in beh if any(in_run(ts, p) for p in benign)]
    bl = {
        "benign_span_s": round(ben_span, 1),
        "rule_hits": dict(Counter(h.kind + ":" + h.rule for h in fh)),
        "rule_incidents": _incidents([(h.kind + ":" + h.rule + ":" + h.comm, h.ts) for h in fh]),
        "behaviour_alerts": len(fb), "behaviour_incidents": _incidents([(b.entity_id, ts) for ts, b in fb]),
        "behaviour_sources": dict(Counter(b.source for _, b in fb)),
        "by_workload": dict(Counter(_label_of(h.ts, benign)["scenario_id"] for h in fh) + Counter(_label_of(ts, benign)["scenario_id"] for ts, _ in fb)),
    }
    day = 86400.0 / ben_span if ben_span else None
    bl["rule_incidents_per_day_extrapolated"] = None if day is None else round(bl["rule_incidents"] * day, 1)
    bl["behaviour_incidents_per_day_extrapolated"] = None if day is None else round(bl["behaviour_incidents"] * day, 1)
    bb = [(ts, b) for ts, b, _ in base_beh]
    base = {"baseline_span_s": round(base_span_s, 1), "rule_hits": dict(Counter(h.kind + ":" + h.rule for h in base_hits)),
            "behaviour_alerts_during_learning": len(bb), "behaviour_incidents_during_learning": _incidents([(b.entity_id, ts) for ts, b in bb])}
    return {"families": fam_out, "per_rule_by_family": per_rule_out, "runs": runtab, "benign_eval": bl, "baseline_pass": base}


class Shapes:
    """Streaming: stored comm / args / file shapes for relevant programs, command-line truncation, and what each live matcher would do with them."""

    def __init__(self):
        self.out = {}

    def add(self, e, p):
        out = self.out
        c = (e["comm"] or "").lower()
        stem = re.sub(r"\.exe$", "", c)
        if stem not in PROGRAMS:
            return
        s = out.setdefault(stem, {"events": 0, "comm_forms": Counter(), "types": Counter(), "args_empty": 0, "args_len_ge_55": 0, "args_len_max": 0, "args_begins_with_program": 0,
                                  "args_samples": Counter(), "file_samples": Counter(), "r018_match": 0, "anchor_comm_exact": 0, "v1_comm_exact": 0, "in_attack_period": 0})
        a = e["args"] or ""
        s["events"] += 1
        s["comm_forms"][e["comm"]] += 1
        s["types"][e["type"]] += 1
        s["args_empty"] += not a
        s["args_len_ge_55"] += len(a.encode("utf-8", "ignore")) >= 55
        s["args_len_max"] = max(s["args_len_max"], len(a.encode("utf-8", "ignore")))
        s["args_begins_with_program"] += a.lower().lstrip('"').startswith(stem)
        if len(s["args_samples"]) < 2000 or a[:60] in s["args_samples"]:
            s["args_samples"][a[:60]] += 1
        if len(s["file_samples"]) < 2000 or e["file"][:60] in s["file_samples"]:
            s["file_samples"][e["file"][:60]] += 1
        s["in_attack_period"] += bool(p and p["label"] == "malicious")
        low = (e["comm"] + " " + a).lower()
        s["r018_match"] += any(x in (a.lower()) for x in ("vssadmin delete shadows", "wbadmin delete", "bcdedit /set", "wmic shadowcopy delete"))
        s["anchor_comm_exact"] += e["comm"] in ("vssadmin", "wmic", "bcdedit", "wbadmin")
        s["v1_comm_exact"] += e["comm"] in ("vssadmin", "wmic", "bcdedit")

    def result(self):
        for s in self.out.values():
            for k in ("comm_forms", "types", "args_samples", "file_samples"):
                if not isinstance(s[k], dict):
                    s[k] = dict(s[k].most_common(8))
        return self.out


def run(a):
    tmp = tempfile.mkdtemp(prefix="live_replay_")
    layer = Layer(tmp)
    base_per = F._periods(a.base_capture, a.host)
    eval_per_probe = F._periods(a.eval_capture, a.host)
    F.check_independent([x for x in base_per if x["label"] == "benign"], eval_per_probe, a.base_capture, a.eval_capture)
    shapes = Shapes()
    bper = replay(layer, a.base_events, a.base_capture, a.host, a.platform, shapes)
    base_hits, base_beh = list(layer.hits), list(layer.beh)
    layer.hits, layer.beh = [], []
    eper = replay(layer, a.eval_events, a.eval_capture, a.host, a.platform, shapes)
    hits, beh = list(layer.hits), list(layer.beh)
    bspan = sum(p["end"] - p["start"] for p in bper if p["label"] == "benign")
    res = summarise(eper, hits, beh, base_hits, base_beh, bspan, a.platform)
    res["field_shapes"] = shapes.result()
    res["engine"] = {"stats": dict(layer.stats), "entities": len(layer.eng._windows), "forest_samples": len(layer.eng._iso_forest.training_data),
                     "forest_trained": layer.eng._iso_forest.model is not None, "stats_unlearned": layer.eng.stats_unlearned,
                     "max_rss_mb": layer.max_rss_mb, "raw_hits": layer.stats["raw_hits"], "ml_alerts_total": sum(1 for _, b, _ in beh if b.source != "invariant")}
    res["meta"] = {"host": a.host, "platform": a.platform, "code_sha": _git_sha(), "base_events": _sha(a.base_events), "eval_events": _sha(a.eval_events),
                   "base_capture": _sha(a.base_capture), "eval_capture": _sha(a.eval_capture), "batch_s": BATCH_S, "thresholds": {"alert": ALERT, "critical": CRITICAL}}
    res["not_replayed"] = NOT_REPLAYED
    res["limits"] = LIMITS
    res["digest"] = hashlib.sha256(json.dumps({k: res[k] for k in ("families", "per_rule_by_family", "runs", "benign_eval", "baseline_pass")}, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return res


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()[:16]


def _git_sha():
    try:
        return subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def render(r):
    L = ["M4.0 live-layer replay  %s (%s)  code %s  digest %s" % (r["meta"]["host"], r["meta"]["platform"], r["meta"]["code_sha"][:10], r["digest"]), ""]
    L.append("A/B/C  per attack family (runs hit / runs; Wilson 95%); rule = R001-R018 incl. sequence rules, c14 = LOLBin chain or command line, anchor = invariant, ml = per-entity score >= 0.65")
    for fam, f in sorted(r["families"].items()):
        L.append("  %-22s n=%d  " % (fam, f["runs"]) + "  ".join("%s %d%s" % (k, f[k]["k"], f[k]["wilson95"]) for k in ("rule", "rule_tree", "c14", "anchor", "behaviour_ml")) + "  median first hit %ss" % f["median_latency_s"])
    L += ["", "per rule by family (runs hit / tree-attributed)"]
    for fam, d in sorted(r["per_rule_by_family"].items()):
        for k, v in sorted(d.items()):
            L.append("  %-22s %-28s %d/%d  tree %d" % (fam, k, v["hit_runs"], v["runs"], v["tree_hit_runs"]))
    b = r["benign_eval"]
    L += ["", "benign time in the evaluation capture: %.0f s" % b["benign_span_s"], "  rule hits %s  incidents %s  (~%s/day extrapolated)" % (b["rule_hits"], b["rule_incidents"], b["rule_incidents_per_day_extrapolated"]),
          "  behaviour alerts %s incidents %s  (~%s/day extrapolated)  sources %s" % (b["behaviour_alerts"], b["behaviour_incidents"], b["behaviour_incidents_per_day_extrapolated"], b["behaviour_sources"]),
          "  by workload %s" % b["by_workload"], "", "baseline pass: %s" % r["baseline_pass"], "", "engine: %s" % r["engine"], "", "D  field shapes (stored form)"]
    for k, s in sorted(r["field_shapes"].items()):
        L.append("  %-11s n=%d empty-args %d  args>=55B %d (max %dB)  args-start-with-program %d  R018 %d  anchor-comm %d  v1-comm %d  attack-period %d" % (
            k, s["events"], s["args_empty"], s["args_len_ge_55"], s["args_len_max"], s["args_begins_with_program"], s["r018_match"], s["anchor_comm_exact"], s["v1_comm_exact"], s["in_attack_period"]))
        L.append("      comm %s" % s["comm_forms"])
        L.append("      args %s" % dict(list(s["args_samples"].items())[:4]))
    L += ["", "per run:"]
    for x in r["runs"]:
        L.append("  %s  rules=%s c14=%s anchors=%s ml=%d max=%.2f first=%s" % (x["run_id"], x["rules"], x["c14"], x["anchors"], x["behaviour_ml_alerts"], x["behaviour_max_score"], x["first_hit_s"]))
    L += ["", "NOT REPLAYED: " + "; ".join(r["not_replayed"]), "", "LIMITS"] + ["  - " + x for x in r["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="live_replay")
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
