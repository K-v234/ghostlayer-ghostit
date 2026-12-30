"""Research programme, part 1: a WINDOW-FEATURE CACHE built once from a lab capture, so later experiments do not read millions of raw events again.
Offline and read-only: it reads an exported events file and its capture log, writes ONE new cache file, and changes no live code, model, threshold or source file.

  python3 -m model_pipeline.gie.research_cache --role baseline --host win-test-01 --events ~/ghostlab_day/events.jsonl --capture ~/ghostlab_day/capture.jsonl \
      --platform windows --out ~/ghostlab_cache/day.cache.jsonl
  python3 -m model_pipeline.gie.research_cache --role eval     --host win-test-01 --events ~/ghostlab_dev/events.jsonl --capture ~/ghostlab_dev/capture.jsonl \
      --platform windows --out ~/ghostlab_cache/dev.cache.jsonl

What a cache holds, per labelled 15 s window (the same windows, labels and time alignment as family_eval, so results are comparable):
  v1       one 17-feature vector per ENTITY (program name as sent, plus uid), computed by the real detection/behavioral/features.py FeatureWindow, which is what the live
           behavioural engine builds (entity = comm:uid). Order is BEHAVIORAL_FEATURES. Nothing is converted from another schema.
  v5       the whole-host vector and one vector per program family, with observed bits (what family_eval scores)
  sets     first-seen candidates (parent>program, program@destination), flows, timer candidates, identity-tool count, runner-tree programs
  label    benign or malicious, run id, scenario id, interpreter, behaviour, split. Used only AFTERWARDS to say what a window was; never an input to a feature.
The header records the sha256 and size of the events file and the capture log, the schema ids, the hashes of the feature code, the git commit and the window settings.

Safety rules enforced here:
  * a capture that declares ANY test-split scenario is refused (the held-out Windows test scenarios are never read by the research programme);
  * only the split 'dev' (and quiet baselines, which belong to every split) is ever cached;
  * an existing output file is never overwritten (previous evidence is preserved) unless --force is given, and the source files are only read."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import subprocess
import sys

from . import capture as C
from . import family_eval as F
from . import lab as L

SCHEMA = "ghost.wincache.v1"
SPLITS_ALLOWED = ("dev",)


class CacheError(Exception):
    pass


def _v1_module():
    """The live v1 extractor, loaded from its file (it is a flat module with no package imports), exactly as lab.py loads features_v2."""
    name = "ghost_features_v1_research"
    if name in sys.modules:
        return sys.modules[name]
    path = os.path.join(L.BEH, "features.py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def file_sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _file_info(path):
    return {"name": os.path.basename(path), "bytes": os.path.getsize(path), "sha256": file_sha256(path)}


def _git_sha():
    try:
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        out = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _clean(seq):
    """JSON has no NaN: a non-finite number is stored as null and comes back as NaN."""
    return [None if (isinstance(x, float) and not math.isfinite(x)) else x for x in seq]


def _restore(seq):
    return [float("nan") if x is None else x for x in seq]


def v1_by_window(events_path, host, t0, t1, window_s=F.WINDOW_S):
    """{window start: {entity: 17 floats}} from the live v1 extractor. Same window alignment and the same event rules as family_eval.stream_buckets (events of the
    platform's own detection engine are skipped, out-of-order events are skipped, events outside the period are skipped). Entity = comm as sent + ':' + uid (the live
    engine's key without tenant and machine, which are constant within one capture); the export has no uid column, so it is 0 there, as in the live engine's default."""
    V1 = _v1_module()
    out, cur_i, win = {}, None, {}

    def close(i):
        out[t0 + i * window_s] = {k: w.to_vector() for k, w in win.items()}

    for e in F.iter_events(events_path, host):
        if F.family_of(e).startswith(F.OWN_PREFIX):
            continue
        sec = e["ts"]
        if not (t0 <= sec < t1 + window_s):
            continue
        i = int((sec - t0) // window_s)
        if cur_i is not None and i < cur_i:
            continue
        if cur_i is None or i != cur_i:
            if cur_i is not None:
                close(cur_i)
            cur_i, win = i, {}
        key = "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)
        w = win.get(key)
        if w is None:
            w = win[key] = V1.FeatureWindow(entity_id=key, window_start=t0 + i * window_s, window_sec=window_s)
        w.add_event(e if e.get("type") else dict(e, type=e.get("event_type")))
    if cur_i is not None:
        close(cur_i)
    return out


def _record(b, p, v1, platform):
    interp, beh, split = F.meta(p["scenario_id"], p.get("platform") or platform)
    x, m = b.host
    return {
        "ws": b.ws, "i": b.i, "n": b.n,
        "run_id": p["run_id"], "scenario_id": p["scenario_id"], "label": p["label"], "family": p["family"], "kind": p["kind"],
        "split": split, "interpreter": interp, "behaviour": beh, "p_start": p["start"], "p_end": p["end"],
        "v1": {k: _clean(list(map(float, v))) for k, v in v1.items()},
        "v5_host": {"x": _clean([float(a) for a in x]), "m": [bool(a) for a in m]},
        "v5_fams": {f: {"x": _clean([float(a) for a in xm[0]]), "m": [bool(a) for a in xm[1]]} for f, xm in b.fams.items()},
        "pairs": sorted([list(map(str, t)) for t in b.pairs]),
        "dests": sorted([list(map(str, t)) for t in b.dests]),
        "flows": sorted([[str(k[0]), str(k[1]), int(v)] for k, v in b.flows.items()]),
        "beacon": sorted([[str(k[0]), str(k[1]), int(v[0]), float(v[1])] for k, v in b.beacon.items()]),
        "priv": int(b.priv), "tree_fams": sorted(b.tree_fams),
    }


def build(events_path, capture_path, host, platform, role, out_path, force=False):
    """-> header dict. Writes out_path (one header line, then one line per labelled window)."""
    if role not in ("baseline", "eval"):
        raise CacheError("role must be baseline or eval")
    if os.path.abspath(out_path) in (os.path.abspath(events_path), os.path.abspath(capture_path)):
        raise CacheError("the output path is a source file")
    if os.path.exists(out_path) and not force:
        raise CacheError("%s exists: previous evidence is not overwritten (use a new name, or --force for a cache you built yourself)" % out_path)
    per_all = F._periods(capture_path, host)
    test_runs = sorted({p["scenario_id"] for p in per_all if p["kind"] == "run" and F.meta(p["scenario_id"], p.get("platform") or platform)[2] not in SPLITS_ALLOWED + ("all",)})
    if test_runs:
        raise CacheError("this capture declares scenarios outside the allowed split %s (%s): refused, the held-out test scenarios are never read by the research programme" % (SPLITS_ALLOWED[0], ", ".join(test_runs[:5])))
    stats = {}
    if role == "baseline":
        per = [p for p in per_all if p["label"] == "benign"]
        if not per:
            raise CacheError("no benign period declared in %s" % capture_path)
        t0, t1 = F._span(per)
        buckets = F.collect_baseline(events_path, capture_path, host, platform, stats)
        items = [(b, C._label(b.ws, b.ws + F.WINDOW_S, per)[0]) for b in buckets]
    else:
        t0, t1 = F._span(per_all)
        items = F.collect_eval(events_path, capture_path, host, platform, stats)
    v1 = v1_by_window(events_path, host, t0, t1)
    V1 = _v1_module()
    recs = [_record(b, p, v1.get(b.ws, {}), platform) for b, p in items]
    bad = [r for r in recs if r["split"] not in SPLITS_ALLOWED + ("all",)]
    if bad:
        raise CacheError("internal: %d windows outside the allowed split" % len(bad))
    code = {f: file_sha256(os.path.join(L.BEH, f)) for f in ("features.py", "features_v2.py")}
    code["family_eval.py"] = file_sha256(os.path.abspath(F.__file__))
    header = {
        "schema": SCHEMA, "role": role, "host": host, "platform": platform, "window_s": F.WINDOW_S, "t0": t0, "t1": t1, "n_windows": len(recs),
        "v1_schema": "locked 17 (detection/behavioral/features.py)", "v1_names": list(V1.BEHAVIORAL_FEATURES), "v5_schema": L.V2.SCHEMA_ID_V5, "v5_names": list(F.NAMES),
        "events": _file_info(events_path), "capture": _file_info(capture_path), "code_sha256": code, "git_sha": _git_sha(),
        "counts": {"malicious": sum(1 for r in recs if r["label"] == "malicious"), "benign": sum(1 for r in recs if r["label"] == "benign"),
                   "runs": len({r["run_id"] for r in recs if r["kind"] == "run"})},
        "split": SPLITS_ALLOWED[0], "own_events_skipped": stats.get("own_events_skipped", 0),
        "note": "labels and periods come from the capture log and are used only to describe windows afterwards; v1 is the live extractor's output; export has no uid column (entity uid is 0)",
    }
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(header, sort_keys=True) + "\n")
        for r in recs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    os.replace(tmp, out_path)
    return header


def load(path, strict=True):
    """-> (header, windows). Refuses another schema, a window count that does not match the header, and (strict) a v1 vector that is not 17 numbers in the live order."""
    with open(path, encoding="utf-8") as fh:
        lines = [x for x in fh.read().split("\n") if x.strip()]
    if not lines:
        raise CacheError("empty cache %s" % path)
    header = json.loads(lines[0])
    if header.get("schema") != SCHEMA:
        raise CacheError("cache schema %r, expected %s" % (header.get("schema"), SCHEMA))
    wins = [json.loads(x) for x in lines[1:]]
    if len(wins) != header["n_windows"]:
        raise CacheError("cache has %d windows, header says %d" % (len(wins), header["n_windows"]))
    V1 = _v1_module()
    if header["v1_names"] != list(V1.BEHAVIORAL_FEATURES):
        raise CacheError("the cache was built with another v1 feature list: refuse to score it with this code")
    for w in wins:
        if w["split"] not in SPLITS_ALLOWED + ("all",):
            raise CacheError("a window of split %r is in the cache" % w["split"])
        for k, v in w["v1"].items():
            if strict and len(v) != 17:
                raise CacheError("entity %s has %d v1 values, not 17" % (k, len(v)))
            w["v1"][k] = _restore(v)
        w["v5_host"] = {"x": _restore(w["v5_host"]["x"]), "m": w["v5_host"]["m"]}
        w["v5_fams"] = {f: {"x": _restore(d["x"]), "m": d["m"]} for f, d in w["v5_fams"].items()}
    return header, wins


def verify_sources(header, events_path, capture_path):
    """-> list of problems (empty = the source files are byte-identical to the ones the cache was built from)."""
    bad = []
    for key, path in (("events", events_path), ("capture", capture_path)):
        if file_sha256(path) != header[key]["sha256"]:
            bad.append("%s file differs from the one the cache was built from" % key)
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--role", choices=("baseline", "eval"), required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--capture", required=True)
    ap.add_argument("--platform", default="linux")
    ap.add_argument("--out", required=True)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    try:
        h = build(os.path.expanduser(a.events), os.path.expanduser(a.capture), a.host, a.platform, a.role, os.path.expanduser(a.out), a.force)
    except (CacheError, C.CaptureError) as e:
        print("research_cache: " + str(e), file=sys.stderr)
        return 2
    print("cache %s: %s, %d windows (%d malicious, %d benign, %d runs); events sha256 %s, capture sha256 %s" % (
        a.out, h["role"], h["n_windows"], h["counts"]["malicious"], h["counts"]["benign"], h["counts"]["runs"], h["events"]["sha256"][:16], h["capture"]["sha256"][:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
