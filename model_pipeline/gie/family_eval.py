"""GIE-13: OFFLINE comparison of how we score behaviour, judged by an ALERT BUDGET instead of a hand-picked threshold. Read-only: changes no live
scoring, threshold, model or file. Lab data written by us: a measurement, not a validation claim.

  python3 -m model_pipeline.gie.family_eval --host vm-test \
      --train-events BASE/events.jsonl --train-capture BASE/capture.jsonl \
      --eval-events CAP/events.jsonl  --eval-capture CAP/capture.jsonl [--budgets 20,50,100,200] [--json OUT]

Why: lab capture 5/6 showed the whole-host scorer cannot tell a small attack from the platform's own busy background (best case: half of the attack
windows at ~340 false alarms a day). Three ideas are compared on the SAME events, each at the SAME number of false alarms per day:
  host_old   the scorer used today in shadow mode (whole host, one window per 15 s)
  host       the same idea with a sane scale floor (a feature that is always 0 in the baseline is scaled by ONE event, not by 0.001)
  family     one window per process family (program name) per 15 s, each family judged against its own baseline; a family with too little history
             is judged against the population of all families (peer comparison). The alert names the family: the analyst sees WHICH program.
  novelty    count of first-seen (parent program -> program) pairs and first-seen (program -> destination) pairs in the 15 s window
  flow       three generic attacker needs, each as surprise against benign windows: a NEW timer (one program -> one destination, regular gaps over 10 min),
             the most connections one program made to one destination, and identity tools (sudo, su ...) started. Names the flow or tool in the alert.
Nothing here sees a label while scoring. The declared lab periods and the runner's process tree are used only AFTERWARDS to say which windows were attacks.

Method (fixed in advance):
  * train capture = a declared quiet baseline. Its first half FITS every scorer; its second half CALIBRATES: for a budget of N alerts per day the
    threshold is the score that the calibration half exceeds at most N/day times (a flag is score > threshold, one flagged 15 s window = one alert, no merging).
  * eval capture = the attack runs and the benign periods declared in it. Scorers are frozen (novelty sets too: an attack is not allowed to teach them).
  * reported per budget: false alarms per day on the eval capture's benign windows, attack windows flagged, attack RUNS with at least one flagged window.
A budget below one alert per calibration window cannot be resolved with a short baseline: the report says what one alert is worth."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict

import numpy as np

from . import bench as B
from . import capture as C
from . import lab as L

V2 = L.V2
NAMES = V2.NAMES_V5            # v5 adds Windows-only features; they are unobserved (masked) on Linux, so Linux scores do not move
WINDOW_S = 15.0
MIN_FAMILY_WINDOWS = 30          # fewer fitted windows than this: judge the family against the population
DAY_S = 86400.0
SCORERS = ("host_old", "host", "family", "novelty", "flow", "combo")
PRIV_TOOLS = {"sudo", "su", "pkexec", "doas", "runuser", "newgrp", "sg"}        # programs whose job is to change who a command runs as
BEACON_MIN = 8            # connections of one program to one destination inside HORIZON_S before regularity means anything
BEACON_CV = 0.3           # std/mean of the gaps: ~0.1 or less is a clean timer, ~0.3 still catches a jittered one (public hunting guidance, not tuned on our runs)
HORIZON_S = 600.0


# ------------------------------------------------------------------ events
def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def family_of(e):
    c = (e.get("comm") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if c.endswith(".exe"):
        c = c[:-4]
    return c or "?"


def _dest(e):
    d = str(e.get("daddr") or e.get("path") or e.get("file") or "")
    if d.count(".") == 3 and d.count(":") == 1:          # a.b.c.d:port -> a.b.c.d (the port of a client is noise; the host is the identity)
        d = d.split(":")[0]
    o = d.split(".")
    if len(o) == 4 and all(x.isdigit() for x in o):
        a, b = int(o[0]), int(o[1])
        if a == 10 or a == 127 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
            return "%s.%s.*" % (o[0], o[1])             # a private address: its network, not the machine (containers get new addresses on every restart)
    return d


def _sig(args):
    """The start of a program's command line, numbers folded: `python3 -c import urllib...` and `python3 -` are different programs, `sleep 5` and `sleep 7` are one."""
    return re.sub(r"\d+", "#", str(args or "")[:40])


def iter_events(path, host):
    """Time-sorted export -> events of `host` with `ts` = platform wall seconds, `ts_agent` = agent clock, `coalesced` an int. Same rules as capture.build_rows."""
    seen = set()
    for e in C._jsonl(path):
        h = e.get("machine_id") or e.get("host")
        if h != host:
            continue
        u = e.get("event_uuid")
        if u:
            if u in seen:
                continue
            seen.add(u)
        c_ = e.get("coalesced")
        if isinstance(c_, str) and c_.strip().isdigit():
            e["coalesced"] = int(c_)
        raw = e.get("ts")
        if isinstance(raw, str) and raw.strip().isdigit():
            raw = int(raw)
        e["ts_agent"] = raw if isinstance(raw, (int, float)) and not isinstance(raw, bool) else None
        ts = e.get("wall")
        if ts is None:
            ts = e.get("ts")
        if isinstance(ts, str) and ts.strip().replace(".", "", 1).isdigit():
            ts = float(ts) if "." in ts else int(ts)
        if not isinstance(ts, (int, float)) or isinstance(ts, bool):
            continue
        sec = ts / 1e9 if ts > 1e12 else float(ts)
        if not (1.5e9 <= sec <= 4e9):
            continue
        e["ts"] = sec
        yield e


class Tree:
    """The runner's process tree. Used ONLY to say afterwards which program windows held attack activity. Never an input to a score."""

    def __init__(self, root):
        self.root, self.pids = root, ({int(root)} if root else set())

    def member(self, e):
        pid, ppid = _int(e.get("pid")), _int(e.get("ppid"))
        if not self.root and pid and "capture_" in (e.get("args") or "") and ("capture_linux.sh" in e["args"] or "capture_windows.ps1" in e["args"]):
            self.root = pid
            self.pids.add(pid)
        if pid and pid not in self.pids and ppid and ppid in self.pids:
            self.pids.add(pid)
        inside = bool(pid) and pid in self.pids
        if (e.get("type") or "") in ("exit", "process_exit") and pid and pid != self.root:
            self.pids.discard(pid)
        return inside


def _vec(w):
    v, o, _ = w.compute()
    return np.array([v[n] for n in NAMES], dtype=float), np.array([o[n] for n in NAMES], dtype=bool)


class Bucket:
    __slots__ = ("i", "ws", "host", "fams", "pairs", "dests", "tree_fams", "tree_ev", "n", "flows", "beacon", "priv", "privpids")

    def __init__(self, i, ws):
        self.i, self.ws, self.host, self.fams = i, ws, None, {}
        self.pairs, self.dests, self.tree_fams, self.n = set(), set(), set(), 0
        self.tree_ev = Counter()
        self.flows, self.beacon, self.priv, self.privpids = Counter(), {}, 0, set()


OWN_PREFIX = "detection:"      # the platform's own rule engine writes events under this program name; they are our OUTPUT, not host behaviour


def stream_buckets(events, host, t0, t1, platform, tree=None, window_s=WINDOW_S, stats=None):
    """Yield one Bucket per 15 s that had events: a whole-host feature vector, one vector per program family, the first-seen candidates, and which families
    held runner-tree events. `events` must be sorted by time. Memory does not grow with the capture."""
    pidcomm, pidsig, cur, win = {}, {}, None, {}
    pair_t = {}                     # (program, destination) -> agent-clock seconds of recent connections (rows, not coalesced repeats)

    def close():
        b = cur
        for pair in b.flows:
            ts = sorted(set(pair_t.get(pair, ())))
            if not ts:
                continue
            ts = [x for x in ts if x >= ts[-1] - HORIZON_S]
            pair_t[pair] = ts
            if len(ts) >= BEACON_MIN:
                gaps = [y - x for x, y in zip(ts, ts[1:])]
                m = sum(gaps) / len(gaps)
                if m > 0:
                    b.beacon[pair] = (len(ts), math.sqrt(sum((g - m) ** 2 for g in gaps) / len(gaps)) / m)
        if len(pair_t) > 50000:
            pair_t.clear()
        b.host = _vec(win["*"])
        b.fams = {f: _vec(w) for f, w in win.items() if f != "*"}
        return b

    for e in events:
        sec = e["ts"]
        pid, comm = _int(e.get("pid")), family_of(e)
        if comm.startswith(OWN_PREFIX):
            if stats is not None:
                stats["own_events_skipped"] = stats.get("own_events_skipped", 0) + 1
            continue
        parent = pidcomm.get(_int(e.get("ppid")), "?")
        if pid and comm != "?":
            pidcomm[pid] = comm
            if len(pidcomm) > 500000:
                pidcomm.clear()
        if pid and V2.EVENT_MAP.get(e.get("type") or e.get("event_type") or "") == "exec" and e.get("args"):
            pidsig[pid] = _sig(e.get("args"))                 # what this process was started with, known to its later connects
            if len(pidsig) > 500000:
                pidsig.clear()
        if not (t0 <= sec < t1 + window_s):
            if tree is not None:
                tree.member(e)
            continue
        i = int((sec - t0) // window_s)
        if cur is not None and i < cur.i:
            continue                                    # out-of-order: tolerated, as in capture.build_rows
        if cur is None or i != cur.i:
            if cur is not None:
                yield close()
            cur, win = Bucket(i, t0 + i * window_s), {}
            win["*"] = L.V2.WindowV5(host, platform, window_start=cur.ws, window_sec=window_s)
        f = comm
        if f not in win:
            win[f] = L.V2.WindowV5(host, platform, window_start=cur.ws, window_sec=window_s)
        win["*"].add_event(e)
        win[f].add_event(e)
        cur.n += 1
        kind = V2.EVENT_MAP.get(e.get("type") or e.get("event_type") or "")
        if kind == "exec":
            cur.pairs.add((parent, comm))
        elif kind == "connect":
            d = _dest(e)
            if d:
                cur.dests.add((comm, d))
            prog = comm + ("|" + pidsig[pid] if pid in pidsig else "")
            full = d                                                  # a flow is a program and a destination NETWORK (a private address by its /16): not one container's port
            if full:
                w_ = e.get("coalesced")
                cur.flows[(prog, full)] += min(max(int(w_), 1), 10000) if isinstance(w_, (int, float)) and not isinstance(w_, bool) else 1
                t_ = V2._agent_seconds(e)
                if t_ is not None:
                    pair_t.setdefault((prog, full), []).append(t_)
        # an identity tool is a PROCESS that is one (its own comm after the exec) or an exec of one (the exec event still carries the caller's comm)
        if comm in PRIV_TOOLS or (kind == "exec" and os.path.basename(str(e.get("exe") or e.get("path") or e.get("file") or "")) in PRIV_TOOLS):
            cur.privpids.add(e.get("pid") if e.get("pid") is not None else comm)
            cur.priv = len(cur.privpids)
        if tree is not None and tree.member(e):
            cur.tree_fams.add(f)
            cur.tree_ev[(f, e.get("type") or e.get("event_type") or "?")] += 1
    if cur is not None:
        yield close()


# ------------------------------------------------------------------ scorers (none of them takes a label)
class Zscorer:
    """Median/MAD z per feature, each divided by how far fitted windows reach on that feature (95th percentile, at least 1); score = largest ratio over
    the features observed in the window. Same idea as FeatureCalibratedZ with ONE change: the scale floor is `quantum`, the smallest positive value
    in the pooled data (= one event in that feature's own unit), not 0.001. A feature that is always 0 in the baseline therefore scores 'how many
    events above usual', not 'infinity'."""

    def fit(self, X, M, quantum):
        n = X.shape[1]
        self.med = np.array([np.median(X[M[:, j], j]) if M[:, j].any() else 0.0 for j in range(n)])
        mad = np.array([np.median(np.abs(X[M[:, j], j] - self.med[j])) if M[:, j].any() else 0.0 for j in range(n)])
        self.scale = np.maximum(1.4826 * mad, quantum)
        self.usable = M.mean(axis=0) >= 0.5
        z = np.abs((X - self.med) / self.scale)
        self.ref = np.array([max(float(np.quantile(z[M[:, j], j], 0.95)) if M[:, j].any() else 1.0, 1.0) for j in range(n)])
        return self

    def ratios(self, x, m):
        """Per feature |z|/ref, nan where the feature is unobserved or unusable."""
        return np.where(m & self.usable, np.abs((x - self.med) / self.scale) / self.ref, np.nan)

    def score(self, x, m):
        ok = m & self.usable
        if not ok.any():
            return float("nan")
        return float(self.ratios(x, m)[ok].max())


def quantum_of(X, M):
    """Per feature, the smallest positive observed value in the pooled fitted data; 1.0 when a feature never moved."""
    q = np.ones(X.shape[1])
    for j in range(X.shape[1]):
        v = X[M[:, j], j]
        v = v[v > 0]
        if v.size:
            q[j] = v.min()
    return q


class FamilyModel:
    def __init__(self, min_windows=MIN_FAMILY_WINDOWS):
        self.min_windows = min_windows

    def fit(self, per_family, quantum):
        """per_family: {family: [(x, m), ...]} from benign fit windows only."""
        allx = [xm for v in per_family.values() for xm in v]
        X, M = np.array([a for a, _ in allx]), np.array([b for _, b in allx])
        self.pop = Zscorer().fit(X, M, quantum)
        self.own = {}
        for f, v in per_family.items():
            if len(v) >= self.min_windows:
                self.own[f] = Zscorer().fit(np.array([a for a, _ in v]), np.array([b for _, b in v]), quantum)
        return self

    def score(self, family, x, m):
        return (self.own.get(family) or self.pop).score(x, m)


class Novelty:
    def __init__(self):
        self.pairs, self.dests = set(), set()

    def learn(self, b):
        self.pairs |= b.pairs
        self.dests |= b.dests

    def score(self, b):
        return float(len(b.pairs - self.pairs) + len(b.dests - self.dests))

    def freeze_copy(self):
        n = Novelty()
        n.pairs, n.dests = set(self.pairs), set(self.dests)
        return n


class Surprise:
    """How rare a value is among benign values: -log10 of the share of fitted benign windows that reached at least this much. 0 for 'as usual', about
    log10(n) for 'beyond everything seen'. Turns unlike things (a count, a regularity, a tool use) into one comparable unit without a hand-set threshold."""

    def fit(self, values):
        self.v = np.sort(np.asarray(values, dtype=float))
        return self

    def score(self, x):
        if x <= 0 or not len(self.v):
            return 0.0
        k = len(self.v) - int(np.searchsorted(self.v, x, side="left"))
        return float(-math.log10((1 + k) / (1 + len(self.v))))


class FlowModel:
    """Three generic things attackers must do, each scored as surprise against benign windows, the largest wins:
      beacon    a program connecting to one destination on a timer (>= BEACON_MIN connections in HORIZON_S, gap cv <= BEACON_CV) that was NOT already
                a regular flow in the benign data (a platform's own heartbeat is not a beacon)
      fan-in    the most connections one program made to one destination in the window (guessing a login = the same flow over and over)
      priv      programs that exist to change identity (sudo, su, pkexec ...) started in the window
    None of the thresholds comes from our own attack runs. An alert names the flow or the tool, so the analyst sees WHAT."""

    def __init__(self):
        self.known_periodic = set()
        self.pair_max = {}
        self.sur = {}

    @staticmethod
    def beacon_pairs(b):
        return {p: (n, cv) for p, (n, cv) in b.beacon.items() if cv <= BEACON_CV}

    def parts(self, b, known=None):
        """Each part in log10 units. fan-in = connections beyond what that very flow reached in benign data (a flow never seen before counts in full);
        beacon = a regular flow that benign data never had, by how many connections made it; priv = surprise of identity tools."""
        known = self.known_periodic if known is None else known
        bp = {p: v for p, v in self.beacon_pairs(b).items() if p not in known}
        beacon = max((math.log10(1 + n) for n, _ in bp.values()), default=0.0)
        fan = max((math.log10(1 + max(0, c - self.pair_max.get(p, 0))) for p, c in b.flows.items()), default=0.0)
        priv = self.sur["priv"].score(float(b.priv)) if "priv" in self.sur else 0.0
        return {"beacon": beacon, "fanin": fan, "priv": priv}, bp

    def learn(self, b):
        self.known_periodic |= set(self.beacon_pairs(b))
        for p, c in b.flows.items():
            if c > self.pair_max.get(p, 0):
                self.pair_max[p] = c

    def fit(self, buckets):
        for b in buckets:
            self.learn(b)
        self.sur = {"priv": Surprise().fit([float(b.priv) for b in buckets])}
        return self

    def score(self, b):
        v, _ = self.parts(b)
        top = max(v, key=v.get)
        return v[top], top

    def freeze_copy(self):
        n = FlowModel()
        n.known_periodic, n.pair_max, n.sur = set(self.known_periodic), dict(self.pair_max), self.sur
        return n


def incidents(flagged, gap=60.0):
    """flagged: [(run_id, window_start_seconds)] of flagged windows -> alerts an analyst would see: flagged windows of one run that are at most `gap`
    seconds apart merge into one."""
    n, last = 0, {}
    for run, ws in sorted(flagged, key=lambda x: (x[0], x[1])):
        if run not in last or ws - last[run] > gap:
            n += 1
        last[run] = ws
    return n


def threshold_for_budget(cal_scores, span_s, per_day):
    """Smallest threshold such that the calibration windows exceed it at most `per_day` times per day. -> (threshold, alerts/day the calibration data would have raised)."""
    s = sorted((x for x in cal_scores if x is not None and not math.isnan(x)), reverse=True)
    if not s or span_s <= 0:
        return None, None
    allowed = int(math.floor(per_day * span_s / DAY_S))
    thr = s[allowed] if allowed < len(s) else min(s) - 1.0
    return thr, sum(1 for x in s if x > thr) * DAY_S / span_s


# ------------------------------------------------------------------ pipeline
def _periods(capture_path, host):
    per = C.periods(capture_path, L.catalogue()).get(host)
    if not per:
        raise C.CaptureError("%s has no declared period for host %s" % (capture_path, host))
    return per


def _span(per):
    return min(p["start"] for p in per), max(p["end"] for p in per)


def collect_baseline(events_path, capture_path, host, platform="linux", stats=None):
    """The labelled-benign windows of the declared baseline, in time order."""
    per = [p for p in _periods(capture_path, host) if p["label"] == "benign"]
    if not per:
        raise C.CaptureError("no benign period declared in %s" % capture_path)
    t0, t1 = _span(per)
    bk = []
    for b in stream_buckets(iter_events(events_path, host), host, t0, t1, platform, stats=stats):
        p, why = C._label(b.ws, b.ws + WINDOW_S, per)
        if p is not None and why == "labelled":
            bk.append(b)
    if len(bk) < 40:
        raise C.CaptureError("only %d benign windows with events: a baseline needs far more" % len(bk))
    return bk


def split_baseline(bk):
    cut = len(bk) // 2
    return bk[:cut], bk[cut:]


def combo_score(st, sc):
    r = st.get("combo")
    if not r:
        return float("nan")
    v = [r[k].score(sc[k][0]) for k in ("flow", "family") if not math.isnan(sc[k][0])]
    return max(v) if v else float("nan")


def fit_state(fit, cal):
    """Fit every scorer on `fit` buckets (benign only) and record the scores `cal` buckets get (also benign only; used to set thresholds)."""
    HX, HM = np.array([b.host[0] for b in fit]), np.array([b.host[1] for b in fit])
    fams = defaultdict(list)
    for b in fit:
        for f, xm in b.fams.items():
            fams[f].append(xm)
    allx = np.vstack([HX] + [np.array([a for a, _ in v]) for v in fams.values()])
    allm = np.vstack([HM] + [np.array([m for _, m in v]) for v in fams.values()])
    q = quantum_of(allx, allm)
    old = B.FeatureCalibratedZ().fit(HX, HM)
    st = {"quantum": q, "host_old": old, "host": Zscorer().fit(HX, HM, q), "family": FamilyModel().fit(fams, q), "novelty": Novelty(), "families_fitted": len(fams),
          "families_own_model": 0, "fit_windows": len(fit), "cal_windows": len(cal)}
    st["families_own_model"] = len(st["family"].own)
    for b in fit:
        st["novelty"].learn(b)
    st["flow"] = FlowModel().fit(fit)
    cal_scores = {s: [] for s in SCORERS}
    for b in cal:
        sc = score_bucket_simple(st, b, learn=True)
        for s in SCORERS:
            cal_scores[s].append(sc[s][0])
    # combo: one alarm if EITHER the flow scorer or the family scorer is rare among the calibration windows. Each score is turned into "how rare among benign
    # calibration windows" (the same unit), so no weight or threshold comes from attack runs.
    st["combo"] = {k: Surprise().fit([x for x in cal_scores[k] if not math.isnan(x)]) for k in ("flow", "family")}
    cal_scores["combo"] = [combo_score(st, {"flow": (a, None), "family": (c, None)}) for a, c in zip(cal_scores["flow"], cal_scores["family"])]
    st["cal_scores"] = cal_scores
    st["cal_span_s"] = len(cal) * WINDOW_S
    return st


def train(events_path, capture_path, host, platform="linux", stats=None):
    """Fit and calibrate on a declared benign baseline (first half fits, second half calibrates)."""
    return fit_state(*split_baseline(collect_baseline(events_path, capture_path, host, platform, stats)))


def score_bucket(st, b, learn=False):
    """-> {scorer: (score, best_family)}. `learn` lets the novelty sets absorb the window AFTER it was scored (calibration only; never during evaluation)."""
    x, m = b.host
    o = st["host_old"].score(x[None, :], m[None, :])[0]
    fs = {f: st["family"].score(f, xm[0], xm[1]) for f, xm in b.fams.items()}
    fs = {f: s for f, s in fs.items() if not math.isnan(s)}
    best = max(fs, key=fs.get) if fs else None
    out = {"host_old": (float(o), None), "host": (st["host"].score(x, m), None),
           "family": (fs[best] if best else float("nan"), best), "novelty": (st["novelty"].score(b), None), "flow": st["flow"].score(b)}
    out["combo"] = (combo_score(st, out), None)
    if learn:
        st["novelty"].learn(b)
        st["flow"].learn(b)
    return out, fs


def score_bucket_simple(st, b, learn=False):
    return score_bucket(st, b, learn)[0]


def collect_eval(events_path, capture_path, host, platform="linux", stats=None):
    """-> [(bucket, period)] for every labelled window of the eval capture. The runner's process tree is followed only to describe attack windows."""
    per = _periods(capture_path, host)
    t0, t1 = _span(per)
    root = next((p["pid"] for p in per if p.get("pid")), None)
    items = []
    for b in stream_buckets(iter_events(events_path, host), host, t0, t1, platform, tree=Tree(root), stats=stats):
        p, why = C._label(b.ws, b.ws + WINDOW_S, per)
        if p is not None and why == "labelled":
            items.append((b, p))
    return items


def evaluate(st, events_path, capture_path, host, budgets, platform="linux"):
    return evaluate_items(st, collect_eval(events_path, capture_path, host, platform), budgets)


def evaluate_items(st, items, budgets):
    frozen = dict(st)
    frozen["novelty"] = st["novelty"].freeze_copy()
    frozen["flow"] = st["flow"].freeze_copy()
    rows = []
    for b, p in items:
        sc, fs = score_bucket(frozen, b)
        nov = sorted("%s>%s" % x if isinstance(x[1], str) and x in b.pairs else "%s@%s" % x for x in ((b.pairs - frozen["novelty"].pairs) | (b.dests - frozen["novelty"].dests)))
        rows.append({"p": p, "attack": p["label"] == "malicious", "scores": sc, "fam_scores": fs, "tree_fams": b.tree_fams, "novel": nov,
                     "host": b.host, "tree_ev": b.tree_ev, "fam_vec": {f: b.fams[f] for f in b.tree_fams if f in b.fams}, "ws": b.ws, "run": p["run_id"]})
    benign = [r for r in rows if not r["attack"]]
    attack = [r for r in rows if r["attack"]]
    digest = hashlib.sha256(json.dumps([[round(r["scores"][s][0], 9) if not math.isnan(r["scores"][s][0]) else None for s in SCORERS] for r in rows]).encode()).hexdigest()[:16]
    runs = defaultdict(list)
    for r in attack:
        runs[(r["p"]["run_id"], r["p"]["scenario_id"])].append(r)
    res = {"benign_windows": len(benign), "attack_windows": len(attack), "attack_runs": len(runs), "score_digest": digest, "budgets": {},
           "resolution_per_day": DAY_S / st["cal_span_s"], "calibration_windows": st["cal_windows"], "fit_windows": st["fit_windows"],
           "families_fitted": st["families_fitted"], "families_with_own_model": st["families_own_model"]}
    ben_s = len(benign) * WINDOW_S
    for N in budgets:
        out = {}
        for s in SCORERS:
            thr, cal_rate = threshold_for_budget(st["cal_scores"][s], st["cal_span_s"], N)
            if thr is None:
                out[s] = None
                continue
            flag = lambda r: (not math.isnan(r["scores"][s][0])) and r["scores"][s][0] > thr
            fa = sum(1 for r in benign if flag(r))
            hit = sum(1 for r in attack if flag(r))
            per_run = {}
            for (rid, sid), rs in runs.items():
                f_ = [r for r in rs if flag(r)]
                attributed = None
                if s == "family":
                    attributed = any(any(fs_ > thr and fam in r["tree_fams"] for fam, fs_ in r["fam_scores"].items()) for r in rs)
                per_run[rid] = {"scenario": sid, "flagged_windows": len(f_), "windows": len(rs), "detected": bool(f_), "attributed_to_runner_program": attributed}
            by_sc = defaultdict(lambda: [0, 0])
            for v in per_run.values():
                by_sc[v["scenario"]][1] += 1
                by_sc[v["scenario"]][0] += 1 if v["detected"] else 0
            inc = incidents([(r["run"], r["ws"]) for r in benign if flag(r)])
            out[s] = {"threshold": thr, "calibration_alerts_per_day": cal_rate,
                      "benign_incidents_per_day": (inc * DAY_S / ben_s) if ben_s else None,
                      "benign_false_alarms": fa, "benign_false_alarms_per_day": (fa * DAY_S / ben_s) if ben_s else None,
                      "attack_windows_flagged": hit, "attack_window_recall": (hit / len(attack)) if attack else None,
                      "runs_detected": sum(1 for v in per_run.values() if v["detected"]), "runs": len(per_run),
                      "by_scenario": {k: "%d/%d" % tuple(v) for k, v in sorted(by_sc.items())},
                      "runs_detected_and_attributed": (sum(1 for v in per_run.values() if v["attributed_to_runner_program"]) if s == "family" else None)}
        res["budgets"][str(N)] = out
    res["ranking"] = ranking(benign, attack, runs, ben_s, budgets)
    res["signals"] = signal_report(attack, benign, frozen)
    res["host_old_equals_host"] = all(abs(r["scores"]["host_old"][0] - r["scores"]["host"][0]) < 1e-9 for r in rows if not math.isnan(r["scores"]["host"][0]))
    cnt = defaultdict(int)
    for r in benign:
        for x in r["novel"]:
            cnt[x] += 1
    res["novelty_benign_windows_with_any"] = sum(1 for r in benign if r["novel"])
    res["novelty_top_items_in_benign"] = sorted(cnt.items(), key=lambda kv: -kv[1])[:15]
    return res


def lowo(base_fit, base_cal, items, budgets):
    """LEAVE ONE WORKLOAD OUT. The declared benign runs of the eval capture (dev build, backup, patching ...) are programs a quiet baseline never saw.
    For each benign workload W: fit on the quiet baseline plus HALF of the other workloads' runs, calibrate on the quiet baseline's calibration half plus the
    other half of those runs, then test on W (never seen in any form) and on every attack window. Thresholds come from calibration only, per budget.
    -> pooled false alarms per day on the held-out workloads, and per scenario the share of attack runs detected (mean over folds)."""
    ben = [(b, p) for b, p in items if p["label"] == "benign"]
    atk = [(b, p) for b, p in items if p["label"] == "malicious"]
    names = sorted({p["scenario_id"] for _, p in ben})
    runs = defaultdict(lambda: defaultdict(list))
    for b, p in atk:
        runs[(p["run_id"], p["scenario_id"])]["w"].append(b)
    acc = {str(N): {s: {"flags": 0, "incidents": 0, "windows": 0, "by_workload": defaultdict(int), "det": defaultdict(float), "folds": 0, "cal_rate": []} for s in SCORERS} for N in budgets}
    for W in names:
        others = [(b, p) for b, p in ben if p["scenario_id"] != W]
        ids = sorted({p["run_id"] for _, p in others})
        fit_ids = set(ids[0::2])
        fit = list(base_fit) + [b for b, p in others if p["run_id"] in fit_ids]
        cal = list(base_cal) + [b for b, p in others if p["run_id"] not in fit_ids]
        st = fit_state(fit, cal)
        frozen = dict(st)
        frozen["novelty"] = st["novelty"].freeze_copy()
        frozen["flow"] = st["flow"].freeze_copy()
        held_items = [(b, p) for b, p in ben if p["scenario_id"] == W]
        held = [score_bucket_simple(frozen, b) for b, p in held_items]
        arun = {k: [score_bucket_simple(frozen, b) for b in v["w"]] for k, v in runs.items()}
        for N in budgets:
            for s in SCORERS:
                thr, rate = threshold_for_budget(st["cal_scores"][s], st["cal_span_s"], N)
                if thr is None:
                    continue
                a = acc[str(N)][s]
                f = sum(1 for sc in held if not math.isnan(sc[s][0]) and sc[s][0] > thr)
                a["flags"] += f
                a["incidents"] += incidents([(p["run_id"], b.ws) for (b, p), sc in zip(held_items, held) if not math.isnan(sc[s][0]) and sc[s][0] > thr])
                a["windows"] += len(held)
                a["by_workload"][W] += f
                a["folds"] += 1
                a["cal_rate"].append(rate)
                per_sc = defaultdict(lambda: [0, 0])
                for (rid, sid), scs in arun.items():
                    per_sc[sid][1] += 1
                    per_sc[sid][0] += 1 if any((not math.isnan(x[s][0])) and x[s][0] > thr for x in scs) else 0
                for sid, (d, n) in per_sc.items():
                    a["det"][sid] += d / n
    out = {"workloads": names, "budgets": {}}
    for N, per in acc.items():
        out["budgets"][N] = {}
        for s, a in per.items():
            if not a["folds"]:
                out["budgets"][N][s] = None
                continue
            out["budgets"][N][s] = {
                "false_alarms_per_day": a["flags"] * DAY_S / (a["windows"] * WINDOW_S) if a["windows"] else None, "held_out_windows": a["windows"],
                "incidents_per_day": a["incidents"] * DAY_S / (a["windows"] * WINDOW_S) if a["windows"] else None,
                "calibration_alerts_per_day_mean": float(np.mean([x for x in a["cal_rate"] if x is not None])),
                "attack_run_share_by_scenario": {k: round(v / a["folds"], 2) for k, v in sorted(a["det"].items())},
                "workloads_that_raised_alarms": {k: v for k, v in sorted(a["by_workload"].items(), key=lambda kv: -kv[1]) if v}}
    return out


def signal_report(attack, benign, st):
    """For each attack scenario: what did the runner's own processes emit, and did any feature move? Says whether a miss is a VISIBILITY problem
    (the events or features are not there) or a SCORING problem (they are there and the score ignores them). Uses the runner tree only to describe."""
    BX = np.array([r["host"][0] for r in benign]) if benign else np.zeros((0, len(NAMES)))
    BM = np.array([r["host"][1] for r in benign]) if benign else np.zeros((0, len(NAMES)), bool)
    p95 = np.array([np.quantile(BX[BM[:, j], j], 0.95) if BM[:, j].any() else np.nan for j in range(len(NAMES))])
    by = defaultdict(list)
    for r in attack:
        by[r["p"]["scenario_id"]].append(r)
    out = {}
    for sid, rs in sorted(by.items()):
        ev, fams = Counter(), Counter()
        for r in rs:
            for (f, t), n in r["tree_ev"].items():
                ev[t] += n
                fams[f] += n
        total = sum(ev.values())
        mapped = sum(n for t, n in ev.items() if V2.EVENT_MAP.get(t) or V2.EVENT_MAP_V5.get(t))
        moved = []
        for j, name in enumerate(NAMES):
            vals = [r["host"][0][j] for r in rs if r["host"][1][j]]
            if not vals or math.isnan(p95[j]):
                continue
            med = float(np.median(vals))
            if med > p95[j]:
                moved.append((name, med, float(p95[j])))
        top, ratios = Counter(), defaultdict(list)
        for r in rs:
            cnt = Counter()
            for (f, t), n in r["tree_ev"].items():
                cnt[f] += n
            if not cnt:
                continue
            f = cnt.most_common(1)[0][0]
            if f not in r["fam_vec"]:
                continue
            x, m = r["fam_vec"][f]
            rt = (st["family"].own.get(f) or st["family"].pop).ratios(x, m)
            if np.isnan(rt).all():
                continue
            j = int(np.nanargmax(rt))
            top[(f, NAMES[j])] += 1
            ratios[(f, NAMES[j])].append(float(rt[j]))
        out[sid] = {"windows": len(rs), "runner_events": total, "mapped_share": (mapped / total) if total else None, "by_type": ev.most_common(8),
                    "by_program": fams.most_common(6), "host_features_above_benign_p95": moved[:6],
                    "busiest_program_top_feature": [{"program": f, "feature": n, "windows": c, "median_ratio": float(np.median(ratios[(f, n)]))} for (f, n), c in top.most_common(3)]}
    return out


def ranking(benign, attack, runs, ben_s, budgets):
    """OPTIMISTIC, for RANKING scorers only: each scorer's threshold is set on the eval capture's own benign windows so that it raises N false alarms a day
    there. A real deployment cannot do this (it needs the benign windows of the day it is judged on)."""
    out = {}
    for N in budgets:
        per = {}
        for s in SCORERS:
            thr, rate = threshold_for_budget([r["scores"][s][0] for r in benign], ben_s, N)
            if thr is None:
                per[s] = None
                continue
            flag = lambda r: (not math.isnan(r["scores"][s][0])) and r["scores"][s][0] > thr
            by = defaultdict(lambda: [0, 0])
            for (rid, sid), rs in runs.items():
                by[sid][1] += 1
                by[sid][0] += 1 if any(flag(r) for r in rs) else 0
            per[s] = {"benign_false_alarms_per_day": rate, "attack_windows_flagged": sum(1 for r in attack if flag(r)),
                      "runs_detected": sum(v[0] for v in by.values()), "runs": sum(v[1] for v in by.values()),
                      "by_scenario": {k: "%d/%d" % tuple(v) for k, v in sorted(by.items())}}
        out[str(N)] = per
    return out


def render(res):
    L_ = ["eval: %d benign windows, %d attack windows in %d runs. fit %d windows, calibrate %d windows (one calibration alert = %.0f per day)." % (
        res["benign_windows"], res["attack_windows"], res["attack_runs"], res["fit_windows"], res["calibration_windows"], res["resolution_per_day"]),
        "families fitted: %d, with their own model (>= %d windows): %d; the rest use the population." % (res["families_fitted"], MIN_FAMILY_WINDOWS, res["families_with_own_model"])]
    for N, per in res["budgets"].items():
        L_.append("")
        L_.append("budget %s alerts/day (calibration)" % N)
        for s in SCORERS:
            v = per.get(s)
            if not v:
                L_.append("  %-9s unavailable" % s)
                continue
            L_.append("  %-9s false alarms/day on eval benign %7.1f (incidents %6.1f) | attack windows %3d (%s) | runs %d/%d | %s" % (
                s, v["benign_false_alarms_per_day"] or 0.0, v["benign_incidents_per_day"] or 0.0, v["attack_windows_flagged"],
                "n/a" if v["attack_window_recall"] is None else "%.0f%%" % (100 * v["attack_window_recall"]), v["runs_detected"], v["runs"],
                " ".join("%s %s" % (k.replace("sim_", ""), x) for k, x in v["by_scenario"].items())))
            if v["runs_detected_and_attributed"] is not None:
                L_.append("            of those, runs where the flagged program was one the runner started: %d" % v["runs_detected_and_attributed"])
    L_.append("")
    L_.append("RANKING VIEW (optimistic: thresholds set on the eval capture's own benign windows; one benign window = %.0f alerts/day here)" % (DAY_S / (res["benign_windows"] * WINDOW_S)))
    for N, per in res["ranking"].items():
        L_.append("budget %s false alarms/day" % N)
        for s in SCORERS:
            v = per.get(s)
            if v:
                L_.append("  %-9s fa/day %6.1f | attack windows %3d | runs %2d/%d | %s" % (s, v["benign_false_alarms_per_day"], v["attack_windows_flagged"], v["runs_detected"], v["runs"],
                          " ".join("%s %s" % (k.replace("sim_", ""), x) for k, x in v["by_scenario"].items())))
    if res.get("lowo"):
        L_.append("")
        L_.append("LEAVE-ONE-WORKLOAD-OUT (honest: thresholds from calibration only; each benign workload is tested by a model that never saw it; %d workloads)" % len(res["lowo"]["workloads"]))
        for N, per in res["lowo"]["budgets"].items():
            L_.append("budget %s alerts/day (calibration)" % N)
            for s in SCORERS:
                v = per.get(s)
                if not v:
                    continue
                L_.append("  %-9s false alarms/day on held-out workloads %7.1f, as incidents %6.1f (%d windows) | attack runs detected: %s" % (
                    s, v["false_alarms_per_day"] or 0.0, v["incidents_per_day"] or 0.0, v["held_out_windows"], " ".join("%s %.0f%%" % (k.replace("sim_", ""), 100 * x) for k, x in v["attack_run_share_by_scenario"].items())))
                if v["workloads_that_raised_alarms"]:
                    L_.append("            raised alarms: %s" % ", ".join("%s %d" % kv for kv in list(v["workloads_that_raised_alarms"].items())[:6]))
    if res.get("own_events_skipped"):
        L_.append("")
        L_.append("platform's own detection events left out of the windows: %d" % res["own_events_skipped"])
    L_.append("")
    L_.append("SIGNAL CHECK: what the runner's own processes emitted per scenario (ratio = that program's feature vs its own baseline: 1 = at its usual top, >1 = beyond it)")
    for sid, v in res["signals"].items():
        L_.append("%s: %d runner events in %d windows, %s of them in event types the features read" % (sid, v["runner_events"], v["windows"],
                  "n/a" if v["mapped_share"] is None else "%.0f%%" % (100 * v["mapped_share"])))
        L_.append("   event types: %s" % ", ".join("%s %d" % x for x in v["by_type"]))
        L_.append("   programs:    %s" % ", ".join("%s %d" % x for x in v["by_program"]))
        L_.append("   host features whose attack median is above the benign 95th percentile: %s" % (", ".join("%s %.3g>%.3g" % x for x in v["host_features_above_benign_p95"]) or "none"))
        L_.append("   busiest runner program, its most-moved feature: %s" % ("; ".join("%s %s in %d windows, ratio %.3g" % (x["program"], x["feature"], x["windows"], x["median_ratio"])
                  for x in v["busiest_program_top_feature"]) or "n/a"))
    L_.append("")
    L_.append("host_old and host give identical scores: %s" % res["host_old_equals_host"])
    L_.append("novelty: %d of %d benign windows hold a first-seen item. most common (item, windows):" % (res["novelty_benign_windows_with_any"], res["benign_windows"]))
    for k, n in res["novelty_top_items_in_benign"]:
        L_.append("   %4d  %s" % (n, k))
    return "\n".join(L_)


def flow_debug(st, items, budget=50.0):
    """Why does the flow scorer score what it scores? Per group (a benign workload or an attack scenario): the raw parts and the surprise, median and max."""
    fm = st["flow"].freeze_copy()
    thr, _ = threshold_for_budget(st["cal_scores"]["flow"], st["cal_span_s"], budget)
    cal = sorted(st["cal_scores"]["flow"])
    out = ["FLOW DIAGNOSTIC (budget %g/day) threshold %s; calibration flow scores: min %.2f median %.2f max %.2f; periodic pairs known from benign: %d"
           % (budget, thr, cal[0], cal[len(cal) // 2], cal[-1], len(fm.known_periodic))]
    g = defaultdict(list)
    for b, p in items:
        v, bp = fm.parts(b)
        sc, top = fm.score(b)
        g[("ATTACK " if p["label"] == "malicious" else "benign ") + p["scenario_id"]].append((v, sc, top, len(b.beacon)))
    for k in sorted(g):
        r = g[k]
        med = lambda f: float(np.median([f(x) for x in r]))
        mx = lambda f: max(f(x) for x in r)
        tops = Counter(x[2] for x in r)
        out.append("  %-34s n=%3d fanin med %5.2f max %5.2f | priv med %.2f max %.2f | beacon pairs med %.0f | score med %.2f max %.2f | winning part %s"
                   % (k, len(r), med(lambda x: x[0]["fanin"]), mx(lambda x: x[0]["fanin"]), med(lambda x: x[0]["priv"]), mx(lambda x: x[0]["priv"]),
                      med(lambda x: x[3]), med(lambda x: x[1]), mx(lambda x: x[1]), dict(tops)))
    out.append("  benign flows known: %d, the busiest reached %d connections in one window; priv max in benign %.0f" % (len(fm.pair_max), max(fm.pair_max.values(), default=0), fm.sur["priv"].v.max()))
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(prog="family_eval")
    p.add_argument("--host", required=True)
    p.add_argument("--platform", default="linux", choices=("linux", "windows"))
    p.add_argument("--train-events", required=True)
    p.add_argument("--train-capture", required=True)
    p.add_argument("--eval-events", required=True)
    p.add_argument("--eval-capture", required=True)
    p.add_argument("--budgets", default="20,50,100,200")
    p.add_argument("--json", default="")
    p.add_argument("--flow-debug", action="store_true", help="print the flow scorer's raw parts per workload and scenario, then stop")
    a = p.parse_args(argv)
    budgets = [float(x) for x in a.budgets.split(",") if x]
    try:
        stats = {}
        base = collect_baseline(a.train_events, a.train_capture, a.host, a.platform, stats)
        fit, cal = split_baseline(base)
        st = fit_state(fit, cal)
        items = collect_eval(a.eval_events, a.eval_capture, a.host, a.platform, stats)
        if a.flow_debug:
            print(flow_debug(st, items, budgets[0]))
            return 0
        res = evaluate_items(st, items, budgets)
        res["lowo"] = lowo(fit, cal, items, budgets)
        res["own_events_skipped"] = stats.get("own_events_skipped", 0)
    except C.CaptureError as ex:
        sys.exit("refused: %s" % ex)
    print(render(res))
    if a.json:
        json.dump(res, open(a.json, "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
