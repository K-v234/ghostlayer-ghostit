"""Builds the --expect input for run_m42 from the RECORDED reports (E0b, E1, E2, E3 JSON files written by the earlier runs). Read-only on the inputs; writes one NEW file.

  python3 -m model_pipeline.gie.m42.expected_digests --out NEW.json --e1 win_e1.json --e2 win_e2.json --e0b win_e0b.json --e3 win_e3.json

A digest is copied verbatim from a recorded report, together with where it came from (file name, file sha256, JSON path, experiment, host, platform, baseline split). Nothing is
computed, derived or guessed from a current run. A recorded value that is not comparable (different split) is listed under not_comparable and not used. Scorers for which no
recorded value was given are listed under unverified: run_m42 then reports them as NOT VERIFIED one by one, never as verified.
Exit codes: 0 written; 2 output exists; 6 an input is unreadable or mixes hosts or platforms."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .. import research_cache as RC
from . import vocab as V

SCHEMA = "ghost.m42.expected.v1"


def _load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


HEX16 = set("0123456789abcdef")


def valid_meta(x):
    return isinstance(x, str) and bool(x.strip())


def valid_digest(x):
    return isinstance(x, str) and len(x) == 16 and set(x) <= HEX16


def _split_of(doc, row_split):
    """The split the recorded run used: the result's own `baseline_split`, else the report's provenance. None when the report does not say."""
    if row_split is not None:
        return row_split
    prov = doc.get("provenance")
    return prov.get("baseline_split") if isinstance(prov, dict) else None


def _e_results(doc, expect_exp):
    """E1 / E2 / E0b report: results[i].candidate.name and results[i].score_digest (and baseline_split)."""
    if doc.get("experiment") != expect_exp:
        raise ValueError("experiment is %r, not %r" % (doc.get("experiment"), expect_exp))
    for i, r in enumerate(doc.get("results", [])):
        yield r["candidate"]["name"], r["score_digest"], _split_of(doc, r.get("baseline_split")), "results[%d].score_digest" % i


def _e3(doc):
    if doc.get("experiment") != "e3":
        raise ValueError("experiment is %r, not 'e3'" % doc.get("experiment"))
    for v, body in doc.get("variants", {}).items():
        if v != "snn":
            continue                                   # the memory ablations are not m42 scorers
        for j, ps in enumerate(body["per_seed"]):
            yield "e3_snn_seed%d" % ps["seed"], ps["digest"], _split_of(doc, None), "variants.snn.per_seed[%d].digest" % j
    for b, body in doc.get("baselines", {}).items():
        yield "e3_" + b, body["digest"], _split_of(doc, None), "baselines.%s.digest" % b


def extract(paths):
    """paths: {"e1": file, "e2": file, "e0b": file, "e3": file} (any subset) -> expected-digest document."""
    digests, prov, not_comparable = {}, {}, []
    hosts, platforms = set(), set()
    for exp, path in paths.items():
        if not path:
            continue
        doc = _load(path)
        meta_ok = valid_meta(doc.get("host")) and valid_meta(doc.get("platform"))
        if meta_ok:
            hosts.add(doc["host"])
            platforms.add(doc["platform"])
        rows = _e3(doc) if exp == "e3" else _e_results(doc, exp)
        sha = RC.file_sha256(path)
        for label, digest, split, where in rows:
            rec = {"source_file": os.path.basename(path), "source_sha256": sha, "json_path": where, "experiment": exp, "host": doc.get("host"), "platform": doc.get("platform"),
                   "baseline_split": split}
            if not meta_ok:
                not_comparable.append({"scorer": label, **rec, "reason": "host or platform missing or invalid in the report: NOT VERIFIED"})
                continue
            if split != V.SPLIT:
                not_comparable.append({"scorer": label, **rec, "reason": "baseline split is %r, not the explicitly recorded %r: NOT VERIFIED" % (split, V.SPLIT)})
                continue
            if not valid_digest(digest):
                not_comparable.append({"scorer": label, **rec, "reason": "recorded digest is not 16 hex characters: NOT VERIFIED"})
                continue
            if label in digests and digests[label] != digest:
                raise ValueError("two recorded reports give different digests for %s" % label)
            digests[label] = digest
            prov[label] = rec
    if len(hosts) > 1 or len(platforms) > 1:
        raise ValueError("inputs mix hosts %s or platforms %s" % (sorted(map(str, hosts)), sorted(map(str, platforms))))
    return {"schema": SCHEMA, "host": hosts.pop() if hosts else None, "platform": platforms.pop() if platforms else None, "digests": digests, "provenance": prov,
            "not_comparable": not_comparable}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    for k in ("e1", "e2", "e0b", "e3"):
        ap.add_argument("--" + k)
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        print("refusing to overwrite %s" % a.out, file=sys.stderr)
        return 2
    try:
        doc = extract({k: getattr(a, k) for k in ("e1", "e2", "e0b", "e3")})
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        print("refused: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 6
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=1, sort_keys=True))
    print(json.dumps({"written": a.out, "digests": len(doc["digests"]), "not_comparable": len(doc["not_comparable"]), "host": doc["host"], "platform": doc["platform"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
