"""Fit the shadow CANDIDATE (feature_calibrated_z) from a GIE dataset and write one small JSON file the detector's shadow tap can load.

Trains only on benign training windows of a dataset whose labels come from declared lab/public scenarios (never customer data, never model output).
The threshold is the (1 - target_fpr) quantile of the benign VALIDATION scores. The file records the dataset manifest hash, the source kind and the
platform it applies to; a model fitted on one platform must not be read as valid for another.
Usage: python3 -m model_pipeline.gie.shadow_train --dataset DIR --platform linux|windows --out FILE [--seed 7] [--target-fpr 0.01]
It does NOT sign, activate or promote anything; the file is for the shadow tap only (detection/behavioral/shadow_tap.py)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

import numpy as np

from . import bench as B
from . import dataset as D
from . import splits as S

SCHEMAS = {"ghost.behaviour.v2": 16, "ghost.behaviour.v3": 17, "ghost.behaviour.v4": 18}


def train(dataset_dir, platform, seed=7, target_fpr=0.01):
    """dataset_dir: one dataset folder or a list of folders (same feature schema); benign trusted windows are pooled, so a long quiet baseline
    can be added to a scenario capture. Each dataset keeps its own run ids, so the split never mixes windows of one run across train and test."""
    if platform not in ("linux", "windows"):
        raise SystemExit("BLOCKED: --platform must be linux or windows")
    dirs = [dataset_dir] if isinstance(dataset_dir, str) else list(dataset_dir)
    manifests = [D.verify_dataset(d) for d in dirs]
    for m_ in manifests:
        if m_["source_kind"] not in ("observed_lab", "public"):
            raise SystemExit("BLOCKED: shadow candidates are fitted only on observed_lab or public data, not %s" % m_["source_kind"])
    if len({m_["feature_schema_id"] for m_ in manifests}) != 1:
        raise SystemExit("BLOCKED: the datasets use different feature schemas")
    manifest = dict(manifests[0], dataset_id="+".join(m_["dataset_id"] for m_ in manifests),
                    manifest_sha256="+".join(m_["manifest_sha256"][:16] for m_ in manifests), claims_allowed=all(m_["claims_allowed"] for m_ in manifests))
    rows = []
    for d in dirs:
        r_, _ = D.load_rows(os.path.join(d, "rows.jsonl"))
        rows += r_
    split = S.split_rows(rows, seed, ())
    S.assert_no_leakage(split, ())
    bt = [r for r in split["train"] if r.label == "benign" and r.trusted and r.family != "baseline"]
    bv = [r for r in split["val"] if r.label == "benign" and r.trusted and r.family != "baseline"]
    # A quiet baseline is ONE long run, so the run-level split would put all of it on one side. Split it in contiguous blocks of 10 windows
    # instead (every fifth block is validation): windows next to each other stay together, and both sides see the whole period.
    base = [r for r in rows if r.family == "baseline" and r.label == "benign" and r.trusted]
    for i, r in enumerate(base):
        (bv if (i // 10) % 5 == 4 else bt).append(r)
    if len(bt) < 20 or len(bv) < 20:
        raise SystemExit("BLOCKED: not enough trusted benign windows in train/val (%d/%d)" % (len(bt), len(bv)))
    Xt, Mt, _ = B.matrices(bt)
    Xv, Mv, _ = B.matrices(bv)
    m = B.FeatureCalibratedZ().fit(Xt, Mt)
    thr = float(np.quantile(m.score(Xv, Mv), 1.0 - target_fpr))
    schema = manifest["feature_schema_id"]
    if schema not in SCHEMAS:
        raise SystemExit("BLOCKED: unknown schema %s" % schema)
    body = {"kind": "ghost.shadow_candidate.v1", "algorithm": "feature_calibrated_z", "platform": platform, "schema": schema,
            "med": m.med.tolist(), "scale": m.scale.tolist(), "usable": [bool(u) for u in m.usable], "ref": m.ref.tolist(), "threshold": thr,
            "trained_on": {"dataset_id": manifest["dataset_id"], "manifest_sha256": manifest["manifest_sha256"], "source_kind": manifest["source_kind"],
                           "claims_allowed": bool(manifest["claims_allowed"]), "benign_train": len(bt), "benign_val": len(bv), "seed": seed, "target_fpr": target_fpr},
            "limitations": "Shadow only. Fitted on lab/public windows written by us; not validated; no authority over alerts or actions."}
    body["model_id"] = "fcz-" + hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    return body


def main(argv=None):
    p = argparse.ArgumentParser(prog="shadow_train")
    p.add_argument("--dataset", required=True, action="append", help="dataset folder; repeat to pool several (benign windows only are used)")
    p.add_argument("--platform", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--target-fpr", type=float, default=0.01)
    a = p.parse_args(argv)
    body = train(a.dataset if len(a.dataset) > 1 else a.dataset[0], a.platform, a.seed, a.target_fpr)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=1, sort_keys=True)
    print("wrote %s model_id=%s platform=%s schema=%s threshold=%.4f benign_train=%d" % (a.out, body["model_id"], a.platform, body["schema"], body["threshold"], body["trained_on"]["benign_train"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
