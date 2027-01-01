"""Run the observability view over ONE platform's exported events file. Read-only: the events file is only read, an existing output is never overwritten, and the frozen
live files are hash-checked before and after (a difference is exit code 3).

  python3 -m model_pipeline.gie.m41e.run_m41e --platform linux   --host vm-test      --events ~/ghostlab_capture5/events.jsonl --out ~/m41e_lin_run1
  python3 -m model_pipeline.gie.m41e.run_m41e --platform windows --host win-test-01  --events ~/ghostlab_dev/events.jsonl      --out ~/m41e_win_run1
  python3 -m model_pipeline.gie.m41e.run_m41e --compare ~/m41e_lin_run1.json ~/m41e_lin_run2.json

Linux and Windows are separate runs and are never combined. The result states what INPUT each feature has; it makes no detection claim."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

from .. import family_eval as F
from . import classify as K
from . import frozen as FZ
from . import view as W

SCHEMA = "ghost.m41e.v1"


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


def run_stream(events, platform, window_s=15.0, keep_vectors=False):
    """events: iterable of dicts with `ts` seconds, in time order (own-engine events are skipped here, as in the research caches). -> (PlatformView, records, counts)."""
    view = W.PlatformView(platform, window_s=window_s, keep_vectors=keep_vectors)
    own = 0
    for e in events:
        if F.family_of(e).startswith(F.OWN_PREFIX):
            own += 1
            continue
        view.feed(e)
    rec = view.finish()
    return view, rec, {"events_fed": view.tally.n, "own_engine_events_skipped": own, "out_of_order_skipped": view.skipped_out_of_order, "windows": view.windows}


def run(platform, host, events_path, hash_input=True):
    before = FZ.hashes()
    info = file_info(events_path, hash_input)
    view, rec, counts = run_stream(F.iter_events(events_path, host), platform)
    after = FZ.hashes()
    changed = [p for p in FZ.FROZEN if before[p] != after[p] or after[p] != FZ.FROZEN[p]]
    return {
        "schema": SCHEMA, "platform": platform, "host": host, "code_sha": git_sha(), "input": info, "window_s": view.window_s, "counts": counts,
        "t0": view.t0, "event_types": dict(view.tally.types.most_common()), "cmdline_duplicates_of_args": view.tally.cmdline_dup, "max_path_bytes": view.tally.max_path,
        "shadow_names": dict(view.tally.shadow), "open_events": view.tally.open_events, "open_flags_nonzero": view.tally.open_flags_nonzero,
        "features": rec, "states": K.states(rec), "digest": K.digest(rec),
        "frozen": {"changed": changed, "checked": len(FZ.FROZEN), "before": before, "after": after},
    }


def render(r):
    L = ["== M4.1e observability view | %s | host %s | schema %s | digest %s" % (r["platform"], r["host"], r["schema"], r["digest"]),
         "input %s (%d bytes, sha256 %s)" % (r["input"]["name"], r["input"]["bytes"], r["input"].get("sha256", "not hashed")[:16]),
         "events fed %d, own-engine skipped %d, out-of-order skipped %d, entity-windows %d" % (r["counts"]["events_fed"], r["counts"]["own_engine_events_skipped"],
                                                                                           r["counts"]["out_of_order_skipped"], r["counts"]["windows"]),
         "frozen files checked %d, changed %d %s" % (r["frozen"]["checked"], len(r["frozen"]["changed"]), r["frozen"]["changed"]), ""]
    for c in K.CLASSES:
        names = [n for n, s in r["states"].items() if s == c]
        L.append("%-22s %2d  %s" % (c, len(names), ", ".join(names)))
    L.append("")
    for n, f in r["features"].items():
        ev = f["evidence"]
        L.append("[%s] %s" % (f["cls"], n))
        for w in f["reason"]:
            L.append("    - " + w)
        L.append("    usable %d of %d accepted-type events; nonzero windows %d of %d; candidates %s" % (ev["usable"], ev["applies"], ev["nonzero_windows"], ev["windows"],
                                                                                                    json.dumps(ev["candidates"], sort_keys=True)))
        for x in f["relations"]:
            L.append("    relation: exact multiple x%.6g with %s over %d windows" % (x["ratio"], x["other"], x["support"]))
    L.append("")
    L.append("NOTE: states describe INPUT. They are not detection results and say nothing about accuracy. Linux and Windows are separate runs.")
    return "\n".join(L)


def compare(a, b):
    """Reproducibility: same input hash, same digest, same states."""
    return {"same_input": a["input"].get("sha256") == b["input"].get("sha256") and a["input"].get("sha256") is not None,
            "same_digest": a["digest"] == b["digest"], "same_states": a["states"] == b["states"], "reproducible": a["digest"] == b["digest"] and a["states"] == b["states"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--platform", choices=("linux", "windows"))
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
    if not (a.platform and a.host and a.events and a.out):
        ap.error("--platform, --host, --events and --out are required")
    out = os.path.expanduser(a.out)
    for ext in (".json", ".txt"):
        if os.path.exists(out + ext):
            print("refusing to overwrite %s" % (out + ext), file=sys.stderr)
            return 2
    r = run(a.platform, a.host, os.path.expanduser(a.events), not a.no_hash)
    with open(out + ".json", "w") as fh:
        json.dump(r, fh, indent=1, sort_keys=True, default=str)
    txt = render(r)
    with open(out + ".txt", "w") as fh:
        fh.write(txt + "\n")
    print(txt)
    return 3 if r["frozen"]["changed"] else 0


if __name__ == "__main__":
    sys.exit(main())
