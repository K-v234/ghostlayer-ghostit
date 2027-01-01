"""Run the Linux event-name mapping over ONE host's exported events file. Read-only: the events file is only read, an existing output is never overwritten, and the frozen files are
hash-checked before and after (a difference is exit code 3). The run also reconciles every candidate count against an independent raw tally (a difference is exit code 5).

  python3 -m model_pipeline.gie.m43.run_m43 --host vm-test --events ~/ghostlab_capture5/events.jsonl --out ~/m43_cap5_run1
  python3 -m model_pipeline.gie.m43.run_m43 --compare ~/m43_cap5_run1.json ~/m43_cap5_run2.json

Linux only. The result states what INPUT each candidate has and how it relates to the live values; it makes no detection claim."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

from .. import family_eval as F
from . import compare as CP
from . import dupcheck as D
from . import frozen as FZ
from . import rawtally as R
from . import states as S
from . import view as W
from . import vocab as V

SCHEMA = "ghost.m43.v1"
RECONCILE_KEYS = ("write_path", "write_nopath", "rename", "rename_path", "unlink", "entropy_exact", "entropy_other")


def file_info(path, do_hash=True):
    info = {"name": os.path.basename(path), "bytes": os.path.getsize(path)}
    if do_hash:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        info["sha256"] = h.hexdigest()
    return info


def git_sha():
    try:
        out = subprocess.run(["git", "-C", FZ.ROOT, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def git_clean(root=None):
    """True only if git says the working tree has NO modification, staged change or untracked file (read-only: `status --porcelain`, no index refresh). Any error or a
    directory that is not a git checkout is NOT clean: an unknown state is never reported as clean."""
    try:
        out = subprocess.run(["git", "--no-optional-locks", "-C", root or FZ.ROOT, "status", "--porcelain"], capture_output=True, text=True, timeout=60)
        return out.returncode == 0 and out.stdout.strip() == ""
    except (OSError, subprocess.SubprocessError):
        return False


def evidence(t):
    """Accepted / usable counts per candidate from the extractor's raw totals (specification section 3)."""
    w = t["write_path"] + t["write_nopath"]
    ent = t["entropy_exact"] + t["entropy_other"]
    ext = dict(applies=w + t["rename"], usable=t["ext_events"], pathdep=t["ext_events"], at_limit=t["at_limit"])
    return {
        "m43_write_rate": dict(applies=w, usable=t["write_path"], pathdep=0, at_limit=0),
        "m43_write_unresolved_rate": dict(applies=w, usable=t["write_nopath"], pathdep=0, at_limit=0),
        "m43_rename_rate": dict(applies=t["rename"], usable=t["rename"], pathdep=0, at_limit=0),
        "m43_unlink_rate": dict(applies=t["unlink"], usable=t["unlink"], pathdep=0, at_limit=0),
        "m43_unique_ext_writes": dict(ext),
        "m43_ext_ratio": dict(ext),
        "m43_entropy_open_rate": dict(applies=ent, usable=t["entropy_exact"], pathdep=0, at_limit=0),
    }


def reconcile(view, raw):
    """Extractor totals (fed windows plus out-of-order skipped events) against the independent raw tally. -> (table, ok)."""
    sk = view.skipped_counts.raw()
    table, ok = {}, True
    for k in RECONCILE_KEYS:
        mine = view.totals[k] + sk[k]
        theirs = raw.c.get(k, 0)
        table[k] = dict(extractor=mine, raw=theirs, equal=(mine == theirs))
        ok = ok and mine == theirs
    inner = view.totals["ext_events"] + sk["ext_events"] == view.totals["write_path"] + sk["write_path"] + view.totals["rename_path"] + sk["rename_path"]
    table["ext_events_consistent"] = dict(extractor=view.totals["ext_events"] + sk["ext_events"], raw=raw.c.get("write_path", 0) + raw.c.get("rename_path", 0), equal=bool(inner))
    return table, ok and inner


def run_stream(events, keep_vectors=False):
    """events: iterable of dicts with `ts` seconds in time order. Own-engine events are skipped as in the research caches. -> (view, rawtally, counts)."""
    view, raw, own = W.View(keep_vectors=keep_vectors), R.RawTally(), 0
    for e in events:
        if F.family_of(e).startswith(F.OWN_PREFIX):
            own += 1
            continue
        ev = e if e.get("type") else dict(e, type=e.get("event_type"))
        raw.observe(ev)
        view.feed(e)
    view.finish()
    return view, raw, {"events_fed": sum(raw.types.values()) - view.skipped, "own_engine_events_skipped": own, "out_of_order_skipped": view.skipped, "windows": view.windows,
                       "windows_with_a_nonzero_value": len(view.rows)}


def build(view, raw, counts):
    names, rows = view.names, view.rows
    tot = dict(view.totals)
    ev = evidence(tot)
    rels = S.exact_relations(rows, names, view.cand_from)
    cands, cls_of = {}, {}
    for name in V.NAMES:
        cls, why = S.classify(name, ev[name], view.nz[name], view.windows, rels, cls_of)
        cls_of[name] = cls
        vi = view.v1_names.index(V.V1_PAIR[name])
        c_only, v_only, both = CP.changed_windows(rows, names.index(name), vi)
        cands[name] = dict(state=cls, reason=why, unit=V.UNIT[name], definition=V.DEFINITION[name], diagnostic=name in V.DIAGNOSTIC, evidence=ev[name],
                           nonzero_windows=view.nz[name], entities_with_nonzero=len(view.entities[name]), distribution=CP.distribution(view.nonzero_values[name]),
                           compared_with=V.V1_PAIR[name], live_nonzero_windows=view.nz[V.V1_PAIR[name]], candidate_nonzero_live_zero=c_only, live_nonzero_candidate_zero=v_only,
                           both_nonzero=both, masked=(cls == S.UNAVAILABLE),
                           relations=[dict(other=(r["a"] if r["b"] == name else r["b"]), ratio=r["ratio"], support=r["support"]) for r in rels if name in (r["a"], r["b"])])
    skip = [n for n in V.NAMES if cands[n]["state"] == S.UNAVAILABLE or view.nz[n] == 0]
    corr = D.pair_correlations(rows, names, view.cand_from, skip=skip)
    coocc = D.cooccurrence(rows, names)
    rec_table, rec_ok = reconcile(view, raw)
    live_nz = {n: view.nz[n] for n in view.v1_names}
    fwr = dict(nonzero_windows=view.v1_fwr_nonzero, nonzero_windows_without_any_real_write=view.v1_only_nonwrite,
               share=(view.v1_only_nonwrite / view.v1_fwr_nonzero if view.v1_fwr_nonzero else None))
    core = {"states": {n: c["state"] for n, c in cands.items()}, "totals": tot, "evidence": ev, "relations": [dict(a=r["a"], b=r["b"], support=r["support"]) for r in rels],
            "corr": corr, "coocc": coocc, "nz": view.nz, "dist": {n: c["distribution"] for n, c in cands.items()}, "counts": counts}
    return {"schema": SCHEMA, "mapping_version": V.MAPPING_VERSION, "platform": V.PLATFORM, "window_s": view.window_s, "counts": counts, "raw_event_types": dict(raw.types.most_common(40)),
            "component_totals": tot, "candidates": cands, "live_feature_nonzero_windows": live_nz, "live_file_write_rate_composition": fwr, "relations": rels, "correlations": corr,
            "cooccurrence": coocc, "reconcile": rec_table, "reconcile_ok": rec_ok, "digest": S.digest(core)}


def run(host, events_path, hash_input=True):
    before = FZ.hashes()
    info = file_info(events_path, hash_input)
    view, raw, counts = run_stream(F.iter_events(events_path, host))
    after = FZ.hashes()
    changed = [p for p in FZ.FROZEN if before[p] != after[p] or after[p] != FZ.FROZEN[p]]
    r = build(view, raw, counts)
    r.update(host=host, code_sha=git_sha(), clean_worktree=git_clean(), input=info, frozen={"changed": changed, "checked": len(FZ.FROZEN), "before": before, "after": after})
    return r


def render(r):
    L = ["== M4.3 Linux event-name mapping | host %s | schema %s | mapping %s | digest %s" % (r["host"], r["schema"], r["mapping_version"], r["digest"]),
         "input %s (%d bytes, sha256 %s)" % (r["input"]["name"], r["input"]["bytes"], r["input"].get("sha256", "not hashed")[:16]),
         "events fed %d, own-engine skipped %d, out-of-order skipped %d, entity-windows %d (%d with a non-zero value)" % (
             r["counts"]["events_fed"], r["counts"]["own_engine_events_skipped"], r["counts"]["out_of_order_skipped"], r["counts"]["windows"], r["counts"]["windows_with_a_nonzero_value"]),
         "frozen files checked %d, changed %d %s" % (r["frozen"]["checked"], len(r["frozen"]["changed"]), r["frozen"]["changed"]),
         "reconcile with the independent raw tally: %s" % ("OK" if r["reconcile_ok"] else "FAILED"),
         "code %s, clean working tree: %s" % (r.get("code_sha", "")[:12] or "unknown", r.get("clean_worktree")), ""]
    for k, x in r["reconcile"].items():
        L.append("  %-22s extractor %d  raw %d  %s" % (k, x["extractor"], x["raw"], "equal" if x["equal"] else "DIFFERENT"))
    L.append("")
    for c in S.CLASSES:
        names = [n for n, x in r["candidates"].items() if x["state"] == c]
        L.append("%-22s %d  %s" % (c, len(names), ", ".join(names)))
    L.append("")
    for n, x in r["candidates"].items():
        ev, d = x["evidence"], x["distribution"]
        L.append("[%s] %s%s" % (x["state"], n, "  (diagnostic)" if x["diagnostic"] else ""))
        L.append("    unit: %s" % x["unit"])
        for w in x["reason"]:
            L.append("    - " + w)
        L.append("    usable %d of %d accepted events; nonzero windows %d of %d; entities %d; p50 %s p90 %s p99 %s max %s; distinct values %d" % (
            ev["usable"], ev["applies"], x["nonzero_windows"], r["counts"]["windows"], x["entities_with_nonzero"], d["p50"], d["p90"], d["p99"], d["max"], d["distinct"]))
        L.append("    live %s: nonzero windows %d; candidate non-zero and live zero %d; live non-zero and candidate zero %d; both %d" % (
            x["compared_with"], x["live_nonzero_windows"], x["candidate_nonzero_live_zero"], x["live_nonzero_candidate_zero"], x["both_nonzero"]))
        for rel in x["relations"]:
            L.append("    relation: exact multiple x%.6g with %s over %d windows" % (rel["ratio"], rel["other"], rel["support"]))
    f = r["live_file_write_rate_composition"]
    L += ["", "live file_write_rate: non-zero in %d windows; %d of them contain no real write event (share %s)" % (f["nonzero_windows"], f["nonzero_windows_without_any_real_write"], f["share"]),
          "windows with two or more file components non-zero together: %s" % json.dumps(r["cooccurrence"], sort_keys=True), "", "Spearman pairs flagged (|rho| >= %.2f):" % V.CORR_FLAG]
    flagged = [c for c in r["correlations"] if c["flag"]]
    L += ["  %s vs %s rho %.4f over %d windows" % (c["a"], c["b"], c["rho"], c["windows"]) for c in flagged] or ["  none"]
    L += ["", "NOTE: states describe INPUT. They are not detection results and say nothing about accuracy. Correlations are descriptive; windows of one entity are not independent.",
          "Linux only. The mapping and its thresholds were fixed before this run."]
    return "\n".join(L)


def compare(a, b):
    """Reproducibility needs ALL of: the same input SHA-256, the same result digest, the same candidate states, the same code SHA (recorded and non-empty), the same non-empty
    mapping version, a clean git working tree in BOTH runs (a commit SHA says nothing about uncommitted edits), and the same non-empty host selector (a different host is a different event stream). Identical computed results from two different input files, or from two different code states, are NOT a reproduction."""
    sa = {n: c["state"] for n, c in a["candidates"].items()}
    sb = {n: c["state"] for n, c in b["candidates"].items()}
    same_in = a["input"].get("sha256") is not None and a["input"].get("sha256") == b["input"].get("sha256")
    same_digest = a["digest"] == b["digest"]
    same_states = sa == sb
    same_code = bool(a.get("code_sha")) and a.get("code_sha") == b.get("code_sha")
    same_map = bool(a.get("mapping_version")) and a.get("mapping_version") == b.get("mapping_version")
    clean = a.get("clean_worktree") is True and b.get("clean_worktree") is True
    same_host = isinstance(a.get("host"), str) and bool(a.get("host")) and a.get("host") == b.get("host")
    return {"same_input": same_in, "same_digest": same_digest, "same_states": same_states, "same_code_sha": same_code, "same_mapping_version": same_map,
            "both_worktrees_clean": clean, "same_host": same_host,
            "reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host")
    ap.add_argument("--events")
    ap.add_argument("--out", help="output base path; writes <out>.json and <out>.txt and refuses to overwrite")
    ap.add_argument("--no-hash", action="store_true")
    ap.add_argument("--compare", nargs=2, metavar=("RUN1", "RUN2"))
    a = ap.parse_args(argv)
    if a.compare:
        x, y = (json.load(open(os.path.expanduser(p))) for p in a.compare)
        c = compare(x, y)
        print(json.dumps(c))
        return 0 if c["reproducible"] else 4
    if not (a.host and a.events and a.out):
        ap.error("--host, --events and --out are required")
    out = os.path.expanduser(a.out)
    for ext in (".json", ".txt"):
        if os.path.exists(out + ext):
            print("refusing to overwrite %s" % (out + ext), file=sys.stderr)
            return 2
    r = run(a.host, os.path.expanduser(a.events), not a.no_hash)
    with open(out + ".json", "w") as fh:
        json.dump(r, fh, indent=1, sort_keys=True, default=str)
    txt = render(r)
    with open(out + ".txt", "w") as fh:
        fh.write(txt + "\n")
    print(txt)
    if r["frozen"]["changed"]:
        return 3
    return 0 if r["reconcile_ok"] else 5


if __name__ == "__main__":
    sys.exit(main())
