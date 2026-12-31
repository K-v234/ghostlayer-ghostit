"""M4.1a: measurement only. Offline, read-only, existing captures only. Nothing here changes a live rule, threshold, model, baseline or agent.

  python3 -m model_pipeline.gie.live_replay_b --host H --platform P --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT
        [--expect-m40 DIGEST] [--expect-a DIGEST]

It runs the M4.0a replay unchanged (the M4.0 live layer, the omitted detectors, score recording) with one observer subclass and adds four measurements:
  W2   rule visibility matrix: for each live rule R001-R018, the sequence rules, C14 and the shadow anchor: how many events pass the rule's own type gate, comm gate and required-field
       gate, and how many events carry the Windows counterpart of a gated type. VISIBILITY ONLY: an event a rule can inspect is not an attack the rule detects.
  W6a  R014 anatomy: which shell, event type, path shape and parent produce the events R014 looks at and the hits it stores, by baseline / benign workload / attack family.
  W7a  T1547 anatomy: which event types, path patterns and match kinds (prefix or substring anywhere) produce T1547 matches, and which of them R017 can never see.
  W4a  recovery-tool frequency: vssadmin, wmic, bcdedit, wbadmin, diskshadow events, with and without arguments, cut at the 55-byte limit, by workload and family.
The observer reads each event after the live layer has processed it and only adds to its own counters; the M4.0 digest must be reproduced (m40_digest), and so must the M4.0a digest on Linux.
Gate tables mirror detection/rules.py as read on 31 Dec 2026; a test checks each gate against the real rule so drift is caught."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A

SHELLS = ("bash", "sh", "dash", "zsh", "fish")
# (rule, types or None = any, comms or None = any, required field). Mirrors detection/rules.py check_event.
GATES = (
    ("R001", frozenset({"canary_hit"}), None, "none"),
    ("R002", None, frozenset({"bash", "sh", "dash", "zsh"}), "file"),
    ("R003", frozenset({"connect"}), None, "dport"),
    ("R004", frozenset({"connect"}), frozenset({"perl", "ruby", "php", "python3", "python", "lua", "node"}), "daddr"),
    ("R005", frozenset({"connect"}), frozenset({"bash", "sh", "dash", "zsh", "fish", "ksh"}), "daddr+dport"),
    ("R012", frozenset({"connect"}), frozenset({"nc", "ncat", "netcat", "socat", "nmap"}), "daddr"),
    ("R006", frozenset({"exec"}), None, "file"),
    ("R007", frozenset({"unlink"}), None, "file"),
    ("R008", frozenset({"exec"}), frozenset({"wget", "curl"}), "args"),
    ("R014", frozenset({"open", "lsm_open", "read"}), frozenset(SHELLS), "file"),
    ("R015", frozenset({"open", "lsm_open", "read"}), None, "file"),
    ("R016", None, None, "args"),
    ("R017", frozenset({"open", "lsm_open", "write"}), None, "file"),
    ("R018", None, None, "args"),
)
# the Windows (and other agent) event name that plays the role of a gated type; used only to count how many events a type mapping would expose
ALT = {"exec": ("process_exec",), "connect": ("net_connect",), "unlink": ("file_delete",), "open": ("file_open",), "lsm_open": (), "read": (), "write": ("file_write",), "canary_hit": ()}
R017_TYPES = frozenset({"open", "lsm_open", "write"})
EXEC_TYPES = ("exec", "process_exec")
TOOLS = ("vssadmin", "wmic", "bcdedit", "wbadmin", "diskshadow")
TOOL_EXACT = ("vssadmin", "wmic", "bcdedit", "wbadmin")        # the comm test of the live anchor no_shadow_delete
TOOL_PREFIX = frozenset(("vss", "wmi", "bcd", "wba", "dis"))
TRUNC = 55                                                    # observed cap of stored Windows command lines
MAX_KEYS = 20000

LIMITS_B = [
    "Visibility counts say how many events a rule's own gate lets through. They do not say the rule detects anything.",
    "Gate tables are a transcription of detection/rules.py (31 Dec 2026); each gate is tested against the real rule on synthetic events. Rule content conditions beyond type, comm and field presence are not counted.",
    "Sequence rules R009 to R011 are reported by event-type presence only; whether one process produced the whole pattern is not counted.",
    "The export has no flags, uid or exe path: R017 write intent, the EMA open path and C10 cannot be judged from it (see W10).",
    "Windows comm is compared after lower-casing and stripping a trailing .exe; path-qualified comm values are not expected in the export and are not handled.",
    "Counts of active minutes are not incidents; per-day figures are not computed here. Benign time is the declared benign runs of the evaluation capture.",
    "Linux and Windows are one physical machine and are never pooled.",
]


def _norm(comm):
    c = (comm or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
    return c[:-4] if c.endswith(".exe") else c


def _need(e, need):
    if need == "none":
        return True
    if need == "file":
        return bool(e.get("file"))
    if need == "args":
        return bool(e.get("args"))
    if need == "daddr":
        return bool(e.get("daddr"))
    if need == "dport":
        return (e.get("dport") or 0) > 0
    return bool(e.get("daddr")) and (e.get("dport") or 0) > 0


def gate_pass(gate, e, alt=False):
    """(type_ok, comm_ok, need_ok) for one gate; alt=True judges the Windows counterpart type and the .exe-stripped lower-case comm."""
    rule, types, comms, need = gate
    et = e.get("type", "")
    if types is None:
        type_ok = True
    elif alt:
        type_ok = any(et in ALT[t] for t in types)
    else:
        type_ok = et in types
    comm = _norm(e.get("comm", "")) if alt else e.get("comm", "")
    comm_ok = comms is None or comm in comms
    return type_ok, comm_ok, _need(e, need)


def _pat(path):
    """A path shape: digit runs and long hex runs become #, only the first three components are kept."""
    s = re.sub(r"[0-9a-fA-F]{8,}|\d+", "#", path or "")
    return "/".join(s.split("/")[:4])[:48]


def t1547_match(paths, file_path):
    """Same test as detectors.mitre_gap_detectors.check_t1547_persistence, but says which path matched and how."""
    for p in paths:
        if file_path.startswith(p):
            return p, "prefix"
        if p.lstrip("~/") in file_path:
            return p, "substring"
    return None, ""


class ReplayB(A.ReplayA):
    INSTANCE = None

    def __init__(self, tmp):
        super().__init__(tmp)
        ReplayB.INSTANCE = self
        self.vis, self.pres, self.rule_extra = {}, {}, []
        self.r014, self.r014_min = Counter(), set()
        self.t1547, self.t1547_min, self.t1547_types = Counter(), set(), Counter()
        self.tool_scn, self.tool_bucket = Counter(), Counter()
        self.per_by_phase = {}
        self._typed, self._alt = {}, {}
        self.t_paths = tuple(self.det.mg.T1547_PATHS)

    # -- helpers
    def set_periods(self, per, phase):
        super().set_periods(per, phase)
        self.per_by_phase[phase] = per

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

    @staticmethod
    def _cls(where):
        return where if where in ("baseline", "outside runs") else ("benign" if where.startswith("benign") else where)

    def _gates_for(self, et):
        if et not in self._typed:
            self._typed[et] = [i for i, g in enumerate(GATES) if g[1] is None or et in g[1]]
            self._alt[et] = [i for i, g in enumerate(GATES) if g[1] is not None and any(et in ALT[t] for t in g[1])]
        return self._typed[et], self._alt[et]

    def _count(self, key, store, cap=MAX_KEYS):
        if key not in store and len(store) >= cap:
            key = key[:1] + ("(other)",) * (len(key) - 1)
        store[key] += 1

    # -- one event, observed after the unchanged live layer and detectors
    def feed(self, e, tree):
        n_hits = len(self.hits)
        super().feed(e, tree)
        ph = self.rec.phase
        et, comm, file_, ts = e["type"], e["comm"], e.get("file") or "", e["ts"]
        v = self.vis.setdefault(ph, {g[0]: [0] * 6 for g in GATES})
        typed, alt = self._gates_for(et)
        for i in typed:
            t_ok, c_ok, n_ok = gate_pass(GATES[i], e)
            row = v[GATES[i][0]]
            row[0] += 1
            if c_ok:
                row[1] += 1
                if n_ok:
                    row[2] += 1
        for i in alt:
            t_ok, c_ok, n_ok = gate_pass(GATES[i], e, alt=True)
            row = v[GATES[i][0]]
            row[3] += 1
            if c_ok:
                row[4] += 1
                if n_ok:
                    row[5] += 1
        pr = self.pres.setdefault(ph, {}).setdefault(et, [0, 0, 0, 0, 0])
        pr[0] += 1
        pr[1] += 1 if e.get("args") else 0
        pr[2] += 1 if file_ else 0
        pr[3] += 1 if e.get("daddr") else 0
        pr[4] += 1 if (e.get("ppid") or 0) > 0 else 0
        parent = None
        # stored rule hits created by this event (same event, same pass): which program, type and file
        for h in self.hits[n_hits:]:
            if h.kind == "rule":
                parent = self.cache.get(R._scope(e) + (e.get("ppid", 0),), "")
                if len(self.rule_extra) < 200000:
                    self.rule_extra.append({"phase": ph, "rule": h.rule, "ts": h.ts, "comm": h.comm, "tree": bool(h.tree), "type": et, "file": file_[:120], "parent": parent})
        # W6a: events R014 looks at (gate pass), not only the ones it stored
        if et in GATES[9][1] and comm in GATES[9][2] and file_ and ("/tmp/" in file_ or "/dev/shm/" in file_):
            w = self._where(ts)
            if parent is None:
                parent = self.cache.get(R._scope(e) + (e.get("ppid", 0),), "")
            self._count((w, comm, et, _pat(file_), parent or "(unknown)"), self.r014)
            self.r014_min.add((w, int(ts // 60)))
        # W7a: T1547 matches (same test as the live function)
        if file_:
            p, kind = t1547_match(self.t_paths, file_)
            if p:
                w = self._where(ts)
                self._count((w, et, p, kind, comm), self.t1547)
                self.t1547_types[(ph, et)] += 1
                self.t1547_min.add((w, et, int(ts // 60)))
        # W4a: recovery tools
        c3 = comm[:3].lower()
        if c3 in TOOL_PREFIX:
            tool = _norm(comm)
            if tool in TOOLS:
                w = self._where(ts)
                k = (w, tool)
                self.tool_scn[k + ("events",)] += 1
                if comm in TOOL_EXACT:
                    self.tool_scn[k + ("comm_exact_anchor_gate",)] += 1
                if et in EXEC_TYPES:
                    self.tool_scn[k + ("exec_events",)] += 1
                    args = e.get("args") or ""
                    if args:
                        self.tool_scn[k + ("exec_with_args",)] += 1
                        if len(args) >= TRUNC:
                            self.tool_scn[k + ("exec_args_at_cap",)] += 1
                        toks = args.lower().split()
                        if toks and _norm(toks[0]) == tool:
                            toks = toks[1:]
                        self._count((self._cls(w), tool, " ".join(toks[:2])[:30]), self.tool_bucket, 5000)


# ------------------------------------------------------------------ tables
def _w2(inst, platform):
    out = {"rules": {}, "event_types": {}, "unreached_types": {}, "sequence": {}, "c14": {}}
    for ph, v in inst.vis.items():
        rows = {}
        for g in GATES:
            r = v[g[0]]
            stored = sum(1 for x in inst.rule_extra if x["rule"] == g[0] and x["phase"] == ph)
            rows[g[0]] = {"types": sorted(g[1]) if g[1] else "any", "comms": sorted(g[2]) if g[2] else "any", "needs": g[3], "type_pass": r[0], "type_comm_pass": r[1], "type_comm_field_pass": r[2],
                          "counterpart_type_events": r[3], "counterpart_after_comm_normalisation": r[4], "counterpart_with_field": r[5], "stored_hits": stored}
        out["rules"][ph] = rows
    typed = set()
    for g in GATES:
        if g[1]:
            typed |= set(g[1])
    for ph, p in inst.pres.items():
        total = sum(x[0] for x in p.values())
        out["event_types"][ph] = {t: {"events": x[0], "with_args": x[1], "with_file": x[2], "with_daddr": x[3], "with_ppid": x[4]} for t, x in sorted(p.items(), key=lambda kv: -kv[1][0])[:20]}
        un = {t: x[0] for t, x in p.items() if t not in typed and not any(t in ALT[a] for a in typed)}
        out["unreached_types"][ph] = {"events_of_types_no_typed_rule_gate_accepts": sum(un.values()), "share": round(sum(un.values()) / total, 4) if total else None,
                                      "top": dict(sorted(un.items(), key=lambda kv: -kv[1])[:10])}
        ex = p.get("exec", [0] * 5)[0] + p.get("process_exec", [0] * 5)[0]
        op = p.get("open", [0] * 5)[2] + p.get("file_open", [0] * 5)[2]
        out["sequence"][ph] = {"R009_needs_exec_and_reads_of_account_files": {"exec_type_events": ex, "open_events_with_file": op},
                               "R010_needs_open_and_exec_under_tmp": {"exec_type_events": ex, "open_events_with_file": op},
                               "R011_needs_three_distinct_sensitive_files": {"events_with_file_any_type": sum(x[2] for x in p.values())},
                               "note": "type presence only; Windows types are counted as the counterpart but the rule itself only reads exec/open"}
        out["c14"][ph] = {"cmdline_gate_events_with_args": sum(x[1] for x in p.values()), "chain_events_with_ppid": sum(x[4] for x in p.values())}
    out["c14"]["engine_stats"] = {k: v for k, v in inst.stats.items() if "chain" in k or k == "events"}
    return out


def _coverage(groups, where_prefix, pct=0.9, top=30):
    items = sorted(((k, n) for k, n in groups.items() if k[0].startswith(where_prefix)), key=lambda kv: -kv[1])
    tot = sum(n for _, n in items)
    acc, keep = 0, []
    for k, n in items:
        keep.append((k, n))
        acc += n
        if tot and acc / tot >= pct:
            break
    return {"events": tot, "groups_total": len(items), "groups_for_90pct": len(keep), "share_covered_by_listed": round(acc / tot, 4) if tot else None,
            "listed": [{"where": k[0], "shell": k[1], "type": k[2], "path_shape": k[3], "parent": k[4], "events": n} for k, n in keep[:top]]}


def _w6a(inst):
    by_where = Counter()
    for k, n in inst.r014.items():
        by_where[k[0]] += n
    stored = Counter((x["phase"], x["comm"], x["type"], _pat(x["file"]), x["parent"] or "(unknown)", x["tree"]) for x in inst.rule_extra if x["rule"] == "R014")
    attack_tree = [x for x in inst.rule_extra if x["rule"] == "R014" and x["phase"] == "eval" and x["tree"]]
    return {"gate_events_by_where": dict(sorted(by_where.items(), key=lambda kv: -kv[1])), "active_minutes_by_where": dict(Counter(w for w, _ in inst.r014_min)),
            "baseline": _coverage(inst.r014, "baseline"), "benign_runs": _coverage(inst.r014, "benign"), "attack_runs": _coverage(inst.r014, "attack:"),
            "stored_hits": [{"phase": k[0], "shell": k[1], "type": k[2], "path_shape": k[3], "parent": k[4], "in_runner_tree": k[5], "stored_hits": n} for k, n in stored.most_common(40)],
            "stored_hits_in_tree_eval": len(attack_tree), "note": "gate events are what R014 looks at; a stored hit is one per second per (program, tree)"}


def _w7a(inst):
    by_type, by_pat = Counter(), Counter()
    for (w, et, p, kind, comm), n in inst.t1547.items():
        by_type[(w, et)] += n
        by_pat[(p, kind)] += n
    groups = [{"where": k[0], "type": k[1], "pattern": k[2], "match_kind": k[3], "comm": k[4], "matches": n, "r017_can_see_type": k[1] in R017_TYPES} for k, n in inst.t1547.most_common(60)]
    r017 = Counter((x["phase"], x["tree"]) for x in inst.rule_extra if x["rule"] == "R017")
    total = sum(inst.t1547.values())
    vis = sum(n for (w, et, p, kind, comm), n in inst.t1547.items() if et in R017_TYPES)
    sub = sum(n for (w, et, p, kind, comm), n in inst.t1547.items() if kind == "substring")
    return {"matches_total": total, "matches_on_types_r017_reads": vis, "matches_on_types_r017_never_reads": total - vis, "matches_by_substring_anywhere": sub,
            "by_type": dict(sorted(((("%s|%s" % k), n) for k, n in by_type.items()), key=lambda kv: -kv[1])[:40]), "by_pattern_and_kind": {"%s|%s" % k: n for k, n in by_pat.most_common()},
            "active_minutes_by_where_and_type": dict(sorted((("%s|%s" % (w, t), n) for (w, t), n in Counter((w, t) for w, t, _ in inst.t1547_min).items()), key=lambda kv: -kv[1])[:40]),
            "groups": groups, "r017_stored_hits_by_phase_and_tree": {"%s|tree=%s" % k: n for k, n in r017.items()},
            "note": "matches are events the T1547 function accepts; the Linux captures contain no persistence attack family, so recall is not measurable here"}


def _w4a(inst):
    scn = {}
    for k, n in inst.tool_scn.items():
        scn.setdefault("%s|%s" % (k[0], k[1]), {})[k[2]] = n
    buckets = {}
    for (cls, tool, b), n in inst.tool_bucket.items():
        buckets.setdefault("%s|%s" % (cls, tool), {})[b or "(args = program name only)"] = n
    tot = Counter()
    for k, n in inst.tool_scn.items():
        tot[(k[1], k[2])] += n
    return {"by_where_and_tool": dict(sorted(scn.items())), "first_two_argument_tokens_by_class_and_tool": {k: dict(sorted(v.items(), key=lambda kv: -kv[1])[:10]) for k, v in sorted(buckets.items())},
            "totals_by_tool": {"%s|%s" % k: n for k, n in sorted(tot.items())}, "args_cap_bytes": TRUNC, "tools": list(TOOLS),
            "note": "exec_with_args counts exec-type events whose stored command line is non-empty; exec_args_at_cap are cut at the stored limit; comm_exact_anchor_gate is what the live anchor no_shadow_delete tests (exact lower-case name, no .exe)"}


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def run(a):
    orig = A.ReplayA
    A.ReplayA = ReplayB
    ReplayB.INSTANCE = None
    try:
        base = A.run(a)
    finally:
        A.ReplayA = orig
    inst = ReplayB.INSTANCE
    res = {"w2": _w2(inst, a.platform), "w6a": _w6a(inst), "w7a": _w7a(inst), "w4a": _w4a(inst)}
    res["digest_b"] = _digest(res)
    checks = {}
    exp = getattr(a, "expect_m40", "") or ""
    checks["m40_digest"] = {"value": base["m40_digest"], "expected": exp or None, "status": ("PASS" if base["m40_digest"] == exp else "FAIL") if exp else "NOT CHECKED"}
    exp_a = getattr(a, "expect_a", "") or ""
    checks["digest_a"] = {"value": base["digest_a"], "expected": exp_a or None, "status": ("PASS" if base["digest_a"] == exp_a else "FAIL") if exp_a else "NOT CHECKED"}
    res.update({"checks": checks, "m40_digest": base["m40_digest"], "digest_a": base["digest_a"], "meta": base["meta"], "limits": LIMITS_B, "engine": base["engine"], "telemetry_event_types": base["telemetry_event_types"]})
    return res


def _row(rule, r):
    return "  %-5s types %-26s comms %-22s need %-11s type %9d +comm %9d +field %9d | counterpart type %8d +comm %8d +field %8d | stored hits %d" % (
        rule, ",".join(r["types"]) if r["types"] != "any" else "any", ("%d names" % len(r["comms"])) if r["comms"] != "any" else "any", r["needs"], r["type_pass"], r["type_comm_pass"],
        r["type_comm_field_pass"], r["counterpart_type_events"], r["counterpart_after_comm_normalisation"], r["counterpart_with_field"], r["stored_hits"])


def render(r):
    L = ["M4.1a  %s (%s)  code %s  digest_b %s" % (r["meta"]["host"], r["meta"]["platform"], r["meta"]["code_sha"][:10], r["digest_b"]),
         "  m40_digest %s [%s]   digest_a %s [%s]" % (r["m40_digest"], r["checks"]["m40_digest"]["status"], r["digest_a"], r["checks"]["digest_a"]["status"]), "",
         "W2  RULE VISIBILITY (events a rule's own gate lets through; NOT detections). 'counterpart' = events of the Windows event name that plays the gated type."]
    for ph, rows in r["w2"]["rules"].items():
        L.append(" phase %s" % ph)
        for rule, row in rows.items():
            L.append(_row(rule, row))
    for ph in r["w2"]["sequence"]:
        L.append(" phase %s sequence rules: %s" % (ph, json.dumps(r["w2"]["sequence"][ph], sort_keys=True)))
        L.append(" phase %s C14: %s   events whose type no typed rule accepts: %s" % (ph, r["w2"]["c14"][ph], r["w2"]["unreached_types"][ph]))
    L.append(" C14 engine stats: %s" % r["w2"]["c14"]["engine_stats"])
    for ph, t in r["w2"]["event_types"].items():
        L.append(" phase %s event types (events / with args / with file / with daddr / with ppid): %s" % (ph, {k: (v["events"], v["with_args"], v["with_file"], v["with_daddr"], v["with_ppid"]) for k, v in list(t.items())[:12]}))
    w6 = r["w6a"]
    L += ["", "W6a R014 ANATOMY: gate events by where %s" % w6["gate_events_by_where"], " active minutes by where %s" % w6["active_minutes_by_where"]]
    for nm in ("baseline", "benign_runs", "attack_runs"):
        c = w6[nm]
        L.append(" %s: %d events, %d groups, %d groups cover %s of events" % (nm, c["events"], c["groups_total"], c["groups_for_90pct"], c["share_covered_by_listed"]))
        for g in c["listed"][:12]:
            L.append("    %-34s shell=%-5s type=%-9s path=%-30s parent=%-18s x%d" % (g["where"], g["shell"], g["type"], g["path_shape"], g["parent"], g["events"]))
    L.append(" stored hits in the runner tree (eval): %d" % w6["stored_hits_in_tree_eval"])
    w7 = r["w7a"]
    L += ["", "W7a T1547 ANATOMY: matches %d, on types R017 reads %d, on types R017 never reads %d, matched by substring anywhere %d" % (w7["matches_total"], w7["matches_on_types_r017_reads"],
                                                                                                                                  w7["matches_on_types_r017_never_reads"], w7["matches_by_substring_anywhere"]),
          " by pattern|kind: %s" % w7["by_pattern_and_kind"], " by where|type: %s" % w7["by_type"], " R017 stored hits: %s" % w7["r017_stored_hits_by_phase_and_tree"]]
    for g in w7["groups"][:15]:
        L.append("    %-34s type=%-10s pattern=%-22s %-9s comm=%-16s x%d  r017 sees type: %s" % (g["where"], g["type"], g["pattern"], g["match_kind"], g["comm"], g["matches"], g["r017_can_see_type"]))
    w4 = r["w4a"]
    L += ["", "W4a RECOVERY TOOLS (args cap %d bytes). by where|tool: counts" % w4["args_cap_bytes"]]
    for k, v in w4["by_where_and_tool"].items():
        L.append("    %-44s %s" % (k, v))
    L.append(" first two argument tokens by class|tool: %s" % w4["first_two_argument_tokens_by_class_and_tool"])
    L += ["", "telemetry present (event types, top): %s" % r["telemetry_event_types"], "", "LIMITS"] + ["  - " + x for x in r["limits"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="live_replay_b")
    p.add_argument("--host", required=True)
    p.add_argument("--platform", default="linux", choices=("linux", "windows"))
    for k in ("base-events", "base-capture", "eval-events", "eval-capture"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--json", default="")
    p.add_argument("--text", default="")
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
