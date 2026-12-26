"""GIE-03: dataset rows, label provenance, manifests with content hashes.

A dataset is a directory: `rows.jsonl` (one row per window), `manifest.json`. A row is a FeatureRecord (gie_v1 shape, schema v1 or v2) plus:
  label            benign | malicious | uncertain | not_applicable
  label_provenance {kind, reviewer, evidence, ts, confidence}   kind: ground_truth_scenario | public_source | analyst_reviewed | rule_derived | weak | synthetic
  host_id, scenario_id, family, technique                       what the split and the per-family report need
Trusted labels (may enter a supervised or evaluation corpus): ground_truth_scenario, public_source, analyst_reviewed AND a sample_kind that is not synthetic.
rule_derived / weak / synthetic labels are kept but never trusted. A label whose provenance says it came from a model prediction is REFUSED outright:
a detector's own output is not ground truth. Raw data is not committed to Git; manifests and hashes are."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def _fr():
    path = os.path.join(ROOT, "detection", "behavioral", "feature_record.py")
    spec = importlib.util.spec_from_file_location("ghost_feature_record", path)
    if "ghost_feature_record" in sys.modules:
        return sys.modules["ghost_feature_record"]
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


FR = _fr()
LABELS = ("benign", "malicious", "uncertain", "not_applicable")
TRUSTED_KINDS = ("ground_truth_scenario", "public_source", "analyst_reviewed")
UNTRUSTED_KINDS = ("rule_derived", "weak", "synthetic")
SOURCE_KINDS = ("public", "observed_lab", "simulated_lab", "synthetic", "customer")      # dataset-level origin
MANIFEST_VERSION = 1


class BadRow(ValueError):
    def __init__(self, reason, detail=""):
        super().__init__(reason + (": " + detail if detail else ""))
        self.reason = reason


class Row:
    __slots__ = ("record", "label", "prov", "host_id", "scenario_id", "family", "technique", "trusted")

    def __init__(self, record, label, prov, host_id, scenario_id, family, technique):
        self.record, self.label, self.prov = record, label, prov
        self.host_id, self.scenario_id, self.family, self.technique = host_id, scenario_id, family, technique
        self.trusted = (label in ("benign", "malicious") and prov["kind"] in TRUSTED_KINDS and record.sample_kind not in ("synthetic", "unknown"))


def parse_row(obj) -> Row:
    if not isinstance(obj, dict):
        raise BadRow("not_an_object")
    try:
        rec = FR.import_record({k: v for k, v in obj.items() if k not in ("label", "label_provenance", "host_id", "scenario_id", "family", "technique")})
    except FR.Rejected as ex:
        raise BadRow("record_" + ex.reason)
    label = obj.get("label")
    if label not in LABELS:
        raise BadRow("bad_label", str(label)[:20])
    prov = obj.get("label_provenance")
    if not isinstance(prov, dict):
        raise BadRow("no_label_provenance")
    kind = prov.get("kind")
    if kind in ("model_predicted", "model", "prediction"):
        raise BadRow("model_prediction_is_not_a_label")
    if kind not in TRUSTED_KINDS + UNTRUSTED_KINDS:
        raise BadRow("unknown_provenance_kind", str(kind)[:30])
    if kind == "analyst_reviewed" and not (prov.get("reviewer") and prov.get("evidence")):
        raise BadRow("review_without_reviewer_or_evidence")
    if kind == "synthetic" and rec.sample_kind != "synthetic":
        raise BadRow("synthetic_label_on_non_synthetic_sample")
    if rec.sample_kind == "synthetic" and kind != "synthetic":
        raise BadRow("synthetic_sample_with_non_synthetic_label")
    host = str(obj.get("host_id") or rec.machine_id or "")
    if not host:
        raise BadRow("no_host_id")
    scen = str(obj.get("scenario_id") or "")
    if not scen:
        raise BadRow("no_scenario_id")
    return Row(rec, label, {k: prov.get(k) for k in ("kind", "reviewer", "evidence", "ts", "confidence")}, host, scen,
               str(obj.get("family") or ""), str(obj.get("technique") or ""))


def row_json(row: Row) -> dict:
    d = row.record.to_json()
    d.update(label=row.label, label_provenance=row.prov, host_id=row.host_id, scenario_id=row.scenario_id, family=row.family, technique=row.technique)
    return d


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_rows(path):
    """-> (rows, stats). Bad rows are counted by reason, never silently used."""
    st = {"read": 0, "accepted": 0, "trusted": 0, "rejected": {}}
    rows, seen = [], set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            st["read"] += 1
            try:
                try:
                    obj = json.loads(line)
                except ValueError:
                    raise BadRow("malformed_json")
                r = parse_row(obj)
            except BadRow as ex:
                st["rejected"][ex.reason] = st["rejected"].get(ex.reason, 0) + 1
                continue
            k = (r.host_id, r.scenario_id, r.record.key())
            if k in seen:
                st["rejected"]["duplicate"] = st["rejected"].get("duplicate", 0) + 1
                continue
            seen.add(k)
            rows.append(r)
    st["accepted"] = len(rows)
    st["trusted"] = sum(1 for r in rows if r.trusted)
    return rows, st


def write_dataset(dirpath, rows, *, dataset_id, version, source_kind, license, source, schema_id, transformations, limitations, seed=None, acquired="", extra=None):
    """Writes rows.jsonl and manifest.json. Returns the manifest."""
    if source_kind not in SOURCE_KINDS:
        raise ValueError("source_kind must be one of %s" % (SOURCE_KINDS,))
    if source_kind == "synthetic" and any(r.record.sample_kind != "synthetic" for r in rows):
        raise ValueError("a synthetic dataset may only hold synthetic samples")
    os.makedirs(dirpath, exist_ok=True)
    p = os.path.join(dirpath, "rows.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(row_json(r), sort_keys=True) + "\n")
    count = lambda f: {}
    by = {}
    for name, fn in (("label", lambda r: r.label), ("label_provenance", lambda r: r.prov["kind"]), ("sample_kind", lambda r: r.record.sample_kind),
                     ("platform", lambda r: r.record.platform or "unknown")):
        d = {}
        for r in rows:
            k = fn(r)
            d[k] = d.get(k, 0) + 1
        by[name] = d
    m = {"manifest_version": MANIFEST_VERSION, "dataset_id": dataset_id, "version": version, "source_kind": source_kind, "source": source,
         "license": license, "acquired": acquired, "feature_schema_id": schema_id, "label_schema": list(LABELS),
         "sample_count": len(rows), "trusted_sample_count": sum(1 for r in rows if r.trusted),
         "host_count": len({r.host_id for r in rows}), "scenario_count": len({r.scenario_id for r in rows}), "families": sorted({r.family for r in rows if r.family}),
         "counts": by, "files": {"rows.jsonl": {"sha256": sha256_file(p), "bytes": os.path.getsize(p)}},
         "transformations": list(transformations), "limitations": list(limitations), "seed": seed, "claims_allowed": source_kind in ("observed_lab", "public", "customer")}
    if extra:
        m["extra"] = extra
    m["manifest_sha256"] = hashlib.sha256(json.dumps({k: v for k, v in m.items() if k != "manifest_sha256"}, sort_keys=True).encode()).hexdigest()
    with open(os.path.join(dirpath, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=2, sort_keys=True)
    return m


def verify_dataset(dirpath):
    """-> manifest, or raises ValueError. Checks the manifest hash, the rows file hash and the counts."""
    with open(os.path.join(dirpath, "manifest.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    body = {k: v for k, v in m.items() if k != "manifest_sha256"}
    if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != m.get("manifest_sha256"):
        raise ValueError("manifest hash mismatch (the manifest was edited)")
    p = os.path.join(dirpath, "rows.jsonl")
    if sha256_file(p) != m["files"]["rows.jsonl"]["sha256"]:
        raise ValueError("rows.jsonl does not match its manifest hash")
    rows, st = load_rows(p)
    if st["rejected"] or len(rows) != m["sample_count"]:
        raise ValueError("rows.jsonl has rejected or missing rows: %s" % (st,))
    return m
