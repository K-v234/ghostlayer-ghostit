"""M4.1a.1 Q1: measurement-only replay VARIANT with every type=detection record left out of the input. Offline, read-only, existing captures only.

  python3 -m model_pipeline.gie.live_replay_c --host H --platform P --base-events .. --base-capture .. --eval-events .. --eval-capture .. --json OUT --text OUT
        [--ref-m40 M40.json] [--ref-a A.json]

Why: the exported captures contain the engine's own detection records (type=detection, comm detection:<rule>), written to the same ClickHouse table as telemetry. The replay feeds them back in
as input. The lab engine reads the raw event topics (GHOST_EVENT_SOURCE=topic), so live it does not see its own records; this variant shows what the replay results look like without them.
Everything else is the M4.0a replay unchanged. The original M4.0 / M4.0a / M4.1a results are not touched: the variant writes new files and only READS the reference files given.
The variant is not a new baseline and promotes nothing: its digests are expected to differ from the originals exactly where detection records mattered.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter

from model_pipeline.gie import capture as C
from model_pipeline.gie import live_replay as R
from model_pipeline.gie import live_replay_a as A

A_SECTIONS = ("detectors", "baseline_detector_hits", "scores", "telemetry_event_types", "engine")
HIGHLIGHT = ("T1547", "R017", "R014", "C15", "benign_eval")
LIMITS_C = [
    "Only type=detection records are removed; nothing else about the input changes. Events that depended on them (for example a parent-name lookup that a detection record overwrote) change too, and are part of the difference.",
    "The variant is a measurement of replay sensitivity, not a corrected result. Original results are preserved as measured.",
    "Windows detection records may be written by the agent itself (and so seen live); the skipped counts are split by comm prefix: 'detection:<rule>' is the engine's own style, anything else is not.",
    "Reference files are read only. The difference lists every numeric or text leaf that changed in the compared sections; unchanged leaves are only counted.",
]


class ReplayC(A.ReplayA):
    INSTANCE = None

    def __init__(self, tmp):
        super().__init__(tmp)
        ReplayC.INSTANCE = self
        self.skipped, self.skipped_comm = Counter(), Counter()

    def feed(self, e, tree):
        if e["type"] == "detection":
            comm = e.get("comm") or ""
            self.skipped[(self.rec.phase, "engine_style" if comm.startswith("detection:") else "other")] += 1
            self.skipped_comm[(self.rec.phase, comm[:40])] += 1
            return
        super().feed(e, tree)


def flat(o, p=""):
    if isinstance(o, dict):
        for k in sorted(o, key=str):
            yield from flat(o[k], p + "/" + str(k))
    elif isinstance(o, (list, tuple)):
        for i, v in enumerate(o):
            yield from flat(v, p + "/" + str(i))
    else:
        yield p, o


def diff(ref, var, sections):
    """Leaf-by-leaf comparison of the named sections. Returns (compared, changed list of (path, ref, var))."""
    r = dict(flat({k: ref.get(k) for k in sections}))
    v = dict(flat({k: var.get(k) for k in sections}))
    changed = []
    for p in sorted(set(r) | set(v)):
        if r.get(p) != v.get(p):
            changed.append((p, r.get(p), v.get(p)))
    return len(set(r) | set(v)), changed


def _mag(c):
    a, b = c[1], c[2]
    num = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool)
    return abs((b or 0) - (a or 0)) if num(a) or num(b) else 0


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def run(a):
    orig_rep, orig_sum = A.ReplayA, R.summarise
    store = {}

    def cap(*args, **kw):
        out = orig_sum(*args, **kw)
        store["m40"] = out
        return out
    A.ReplayA, R.summarise = ReplayC, cap
    ReplayC.INSTANCE = None
    try:
        res = A.run(a)
    finally:
        A.ReplayA, R.summarise = orig_rep, orig_sum
    inst = ReplayC.INSTANCE
    m40 = store["m40"]
    res["m40_full"] = {k: m40[k] for k in A.M40_KEYS}
    res["variant"] = {"excluded": "type=detection", "skipped": {"%s|%s" % k: n for k, n in sorted(inst.skipped.items())},
                      "skipped_by_comm": {"%s|%s" % k: n for k, n in inst.skipped_comm.most_common(25)}}
    res["limits_c"] = LIMITS_C
    cmp = {}
    ref = getattr(a, "ref_m40", "") or ""
    if ref:
        with open(ref) as fh:
            rj = json.load(fh)
        n, ch = diff(rj, res["m40_full"], A.M40_KEYS)
        cmp["m40"] = {"reference": ref, "reference_digest": rj.get("digest") or rj.get("m40_digest"), "variant_m40_digest": res["m40_digest"], "leaves_compared": n, "leaves_changed": len(ch),
                      "changed_top": [{"path": p, "reference": x, "variant": y} for p, x, y in sorted(ch, key=lambda c: -_mag(c))[:80]],
                      "changed_highlight": [{"path": p, "reference": x, "variant": y} for p, x, y in ch if any(h in p for h in HIGHLIGHT)][:80]}
    refa = getattr(a, "ref_a", "") or ""
    if refa:
        with open(refa) as fh:
            rj = json.load(fh)
        n, ch = diff(rj, res, A_SECTIONS)
        cmp["a"] = {"reference": refa, "reference_digest_a": rj.get("digest_a"), "reference_code_sha": (rj.get("meta") or {}).get("code_sha"), "variant_digest_a": res["digest_a"], "leaves_compared": n, "leaves_changed": len(ch),
                    "changed_top": [{"path": p, "reference": x, "variant": y} for p, x, y in sorted(ch, key=lambda c: -_mag(c))[:80]],
                    "changed_highlight": [{"path": p, "reference": x, "variant": y} for p, x, y in ch if any(h in p for h in HIGHLIGHT)][:80]}
    res["compare"] = cmp
    res["digest_c"] = _digest({"variant": res["variant"], "compare": cmp})
    return res


def render(r):
    v = r["variant"]
    L = ["M4.1a.1 Q1 variant (type=detection left out)  %s (%s)  code %s  digest_c %s" % (r["meta"]["host"], r["meta"]["platform"], r["meta"]["code_sha"][:10], r["digest_c"]),
         "  variant m40_digest %s   variant digest_a %s   (expected to differ from the originals where detection records mattered)" % (r["m40_digest"], r["digest_a"]), "",
         "RECORDS LEFT OUT (phase|class): %s" % v["skipped"], "  by comm: %s" % v["skipped_by_comm"]]
    for key, title in (("m40", "COMPARED WITH THE ORIGINAL M4.0 SECTIONS (families, per_rule_by_family, runs, benign_eval, baseline_pass)"),
                       ("a", "COMPARED WITH THE ORIGINAL M4.0a SECTIONS (detectors, baseline_detector_hits, scores, telemetry_event_types, engine)")):
        c = r["compare"].get(key)
        if not c:
            continue
        L += ["", title, "  reference %s  ref digest %s  ref code %s" % (c["reference"], c.get("reference_digest") or c.get("reference_digest_a"), c.get("reference_code_sha")),
              "  leaves compared %d, changed %d" % (c["leaves_compared"], c["leaves_changed"]), "  highlighted paths that changed:"]
        for x in c["changed_highlight"][:40]:
            L.append("    %s: %s -> %s" % (x["path"], x["reference"], x["variant"]))
        L.append("  largest changes:")
        for x in c["changed_top"][:40]:
            L.append("    %s: %s -> %s" % (x["path"], x["reference"], x["variant"]))
    L += ["", "LIMITS"] + ["  - " + x for x in r["limits_c"]]
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser(prog="live_replay_c")
    p.add_argument("--host", required=True)
    p.add_argument("--platform", default="linux", choices=("linux", "windows"))
    for k in ("base-events", "base-capture", "eval-events", "eval-capture"):
        p.add_argument("--" + k, required=True)
    p.add_argument("--json", default="")
    p.add_argument("--text", default="")
    p.add_argument("--ref-m40", default="")
    p.add_argument("--ref-a", default="")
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
