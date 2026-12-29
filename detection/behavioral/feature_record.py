"""GIE-01: the versioned FeatureRecord contract and a STRICT importer for every record shape that exists today.

Why: GhostIsolationForest._log_vector writes {"ts", "v": [17 ordered floats]} but train.load_training_data read named keys with .get(name, 0.0),
so every logged window became 17 zeros that still counted as a 'real' sample (GIE-001). Here a record is accepted only when its shape, schema,
length, order and numbers are all provable; anything else is rejected with a reason that is counted. Absent is never zero: a value is either
observed, or its mask bit says it is not.

Schema: feature_schema_id 'ghost.behaviour.v1' = the locked 17 names of detection/behavioral/features.py in that order. names_sha256 pins the order;
a record that carries a different hash is refused (the order is not guessed). Features the contract marks 'unavailable' are never observed.

Shapes accepted (all become FeatureRecord):
  gie_v1     {"record_schema_version":1,"feature_schema_id":..,"names_sha256":..,"v":[..],"obs":[bool..],"ts":..,"sample_kind":..,+identity}
  fv_log_v1  {"ts":epoch,"v":[17 floats]}                    legacy logger line: order = schema v1 by definition of that logger; sample_kind 'unknown'
  named_v1   {"<feature name>": value, ... all 17 ...}       legacy trainer shape: every one of the 17 names must be present, no more, no fewer
Standard library only (no numpy) so the CI and the agent can import it."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import sys
from dataclasses import dataclass, field
from typing import Iterable, Optional

SCHEMA_ID = "ghost.behaviour.v1"
RECORD_VERSION = 1
SAMPLE_KINDS = ("observed", "simulated", "synthetic", "replayed", "unknown")
MAX_ABS = 1e12

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_features():
    path = os.path.join(_HERE, "features.py")
    spec = importlib.util.spec_from_file_location("ghost_behavioral_features_fr", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_F = _load_features()
NAMES = tuple(_F.BEHAVIORAL_FEATURES)
NAMES_SHA256 = hashlib.sha256(",".join(NAMES).encode()).hexdigest()
UNAVAILABLE = frozenset(n for n, c in _F.FEATURE_CONTRACT.items() if c["status"] == "unavailable")
SCHEMA_V2 = "ghost.behaviour.v2"


def _v2_module():
    path = os.path.join(_HERE, "features_v2.py")
    spec = importlib.util.spec_from_file_location("ghost_features_v2_fr", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_V2MOD = _v2_module()
NAMES_V2 = tuple(_V2MOD.NAMES)
SCHEMA_V3 = "ghost.behaviour.v3"
NAMES_V3 = tuple(_V2MOD.NAMES_V3)
SCHEMA_V4 = "ghost.behaviour.v4"
NAMES_V4 = tuple(_V2MOD.NAMES_V4)
SCHEMA_V5 = "ghost.behaviour.v5"
NAMES_V5 = tuple(_V2MOD.NAMES_V5)
# schema id -> (ordered names, names hash, names that can never be observed)
SCHEMAS = {SCHEMA_ID: (NAMES, NAMES_SHA256, UNAVAILABLE),
           SCHEMA_V2: (NAMES_V2, hashlib.sha256(",".join(NAMES_V2).encode()).hexdigest(), frozenset()),
           SCHEMA_V3: (NAMES_V3, hashlib.sha256(",".join(NAMES_V3).encode()).hexdigest(), frozenset()),
           SCHEMA_V4: (NAMES_V4, hashlib.sha256(",".join(NAMES_V4).encode()).hexdigest(), frozenset()),
           SCHEMA_V5: (NAMES_V5, hashlib.sha256(",".join(NAMES_V5).encode()).hexdigest(), frozenset())}
# observed by definition for a legacy record: everything the contract does not call unavailable
LEGACY_MASK = tuple(n not in UNAVAILABLE for n in NAMES)


class Rejected(ValueError):
    """The record cannot be trusted. .reason is a short stable code that is counted."""
    def __init__(self, reason, detail=""):
        super().__init__(reason + (": " + detail if detail else ""))
        self.reason = reason


@dataclass(frozen=True)
class FeatureRecord:
    values: tuple                     # 17 floats in NAMES order; the value of an unobserved feature is NOT meaningful, read the mask
    observed: tuple                   # 17 bools
    ts: float                         # event/window time (epoch seconds)
    shape: str                        # which shape it was imported from
    sample_kind: str = "unknown"
    feature_schema_id: str = SCHEMA_ID
    tenant_id: str = ""
    machine_id: str = ""
    boot_id: str = ""
    entity: str = ""
    platform: str = ""
    collector_version: str = ""
    quality: tuple = ()               # quality flags, e.g. ("telemetry_loss",)
    extra: dict = field(default_factory=dict, compare=False)

    def to_json(self) -> dict:
        d = {"record_schema_version": RECORD_VERSION, "feature_schema_id": self.feature_schema_id, "names_sha256": SCHEMAS[self.feature_schema_id][1],
             "ts": self.ts, "v": list(self.values), "obs": list(self.observed), "sample_kind": self.sample_kind}
        for k in ("tenant_id", "machine_id", "boot_id", "entity", "platform", "collector_version"):
            if getattr(self, k):
                d[k] = getattr(self, k)
        if self.quality:
            d["quality"] = list(self.quality)
        return d

    def key(self):
        """Duplicate detection: same window time and same values."""
        return (self.tenant_id, self.machine_id, self.entity, round(self.ts, 2), self.values)


def _num(x):
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise Rejected("not_a_number", repr(x)[:40])
    f = float(x)
    if not math.isfinite(f):
        raise Rejected("non_finite")
    if abs(f) > MAX_ABS:
        raise Rejected("out_of_range")
    return f


def _vector(v, n=None):
    n = len(NAMES) if n is None else n
    if not isinstance(v, list):
        raise Rejected("vector_not_a_list")
    if len(v) != n:
        raise Rejected("wrong_length", "%d != %d" % (len(v), n))
    return tuple(_num(x) for x in v)


def _ts(rec):
    ts = rec.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(float(ts)) or float(ts) <= 0:
        raise Rejected("no_timestamp")
    return float(ts)


def import_record(rec) -> FeatureRecord:
    if not isinstance(rec, dict):
        raise Rejected("not_an_object")
    if "record_schema_version" in rec:                                   # the versioned shape: everything must match exactly
        if rec["record_schema_version"] != RECORD_VERSION:
            raise Rejected("unknown_record_version", str(rec["record_schema_version"])[:20])
        sid = rec.get("feature_schema_id")
        if sid not in SCHEMAS:
            raise Rejected("unknown_feature_schema", str(sid)[:40])
        names, names_hash, never = SCHEMAS[sid]
        if rec.get("names_sha256") != names_hash:
            raise Rejected("feature_order_mismatch")
        v = _vector(rec.get("v"), len(names))
        obs = rec.get("obs")
        if not isinstance(obs, list) or len(obs) != len(names) or not all(isinstance(b, bool) for b in obs):
            raise Rejected("bad_observed_mask")
        if any(o and n in never for o, n in zip(obs, names)):
            raise Rejected("unavailable_feature_marked_observed")
        kind = rec.get("sample_kind", "unknown")
        if kind not in SAMPLE_KINDS:
            raise Rejected("unknown_sample_kind", str(kind)[:20])
        q = rec.get("quality") or []
        if not isinstance(q, list) or not all(isinstance(x, str) for x in q):
            raise Rejected("bad_quality_flags")
        ident = {k: str(rec.get(k, "")) for k in ("tenant_id", "machine_id", "boot_id", "entity", "platform", "collector_version")}
        return FeatureRecord(values=v, observed=tuple(obs), ts=_ts(rec), shape="gie_v1", sample_kind=kind, quality=tuple(q), feature_schema_id=sid, **ident)
    if "v" in rec:                                                       # legacy logger line
        extra = set(rec) - {"ts", "v"}
        if extra:
            raise Rejected("unexpected_fields", ",".join(sorted(extra))[:60])
        return FeatureRecord(values=_vector(rec["v"]), observed=LEGACY_MASK, ts=_ts(rec), shape="fv_log_v1")
    if any(n in rec for n in NAMES):                                     # legacy named shape: all 17 or nothing
        missing = [n for n in NAMES if n not in rec]
        if missing:
            raise Rejected("named_record_missing_features", ",".join(missing)[:80])
        extra = set(rec) - set(NAMES) - {"ts"}
        if extra:
            raise Rejected("unexpected_fields", ",".join(sorted(extra))[:60])
        return FeatureRecord(values=tuple(_num(rec[n]) for n in NAMES), observed=LEGACY_MASK, ts=_ts(rec), shape="named_v1")
    raise Rejected("unknown_shape")


def load_file(path, rotated=True):
    """-> (records, stats). One bad line never stops the rest; every rejection reason is counted. Exact duplicates are dropped once."""
    st = {"read": 0, "accepted": 0, "duplicate": 0, "rejected": {}}
    seen, out = set(), []
    paths = [p for p in ((path + ".1") if rotated else None, path) if p and os.path.exists(p)]
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                st["read"] += 1
                try:
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        raise Rejected("malformed_json")
                    r = import_record(obj)
                except Rejected as ex:
                    st["rejected"][ex.reason] = st["rejected"].get(ex.reason, 0) + 1
                    continue
                if r.key() in seen:
                    st["duplicate"] += 1
                    continue
                seen.add(r.key())
                out.append(r)
    st["accepted"] = len(out)
    return out, st


def source_of(records: Iterable[FeatureRecord]) -> str:
    """The honest data_source label for a model's audit metadata: 'real' only when EVERY record says it was observed."""
    kinds = {r.sample_kind for r in records}
    if not kinds:
        return "unknown"
    if kinds == {"observed"}:
        return "real"
    if kinds == {"synthetic"}:
        return "synthetic"
    return "unknown" if "unknown" in kinds else "mixed"


def writer_record(fv: dict, ts: float, sample_kind="observed", **ident) -> dict:
    """The line the logger writes: the legacy {ts, v} fields (so older readers keep working) plus the versioned fields. A feature that is
    missing from `fv`, not finite, or unavailable by contract is marked NOT observed instead of being written as an observed 0.0."""
    v, obs = [], []
    for n in NAMES:
        x = fv.get(n)
        ok = (n not in UNAVAILABLE) and isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x)) and abs(float(x)) <= MAX_ABS
        v.append(float(x) if ok else 0.0)
        obs.append(bool(ok))
    d = {"ts": round(ts, 2), "v": v, "record_schema_version": RECORD_VERSION, "feature_schema_id": SCHEMA_ID, "names_sha256": NAMES_SHA256,
         "obs": obs, "sample_kind": sample_kind}
    d.update({k: str(x) for k, x in ident.items() if x})
    return d


def writer_record_v2(values: dict, observed: dict, ts: float, sample_kind="observed", quality=(), **ident) -> dict:
    """A v2 line from WindowV2.compute(): values and observed bits are taken as given (the extractor decided what was measured)."""
    return _writer_record(SCHEMA_V2, values, observed, ts, sample_kind, quality, **ident)


def writer_record_v3(values: dict, observed: dict, ts: float, sample_kind="observed", quality=(), **ident) -> dict:
    """A v3 line (v2 plus net_gap_cv) from WindowV3.compute()."""
    return _writer_record(SCHEMA_V3, values, observed, ts, sample_kind, quality, **ident)


def writer_record_v4(values: dict, observed: dict, ts: float, sample_kind="observed", quality=(), **ident) -> dict:
    """A v4 line (v3 plus exec_chain_ct) from WindowV4.compute(). Offline lab data only; the live logger still writes v2."""
    return _writer_record(SCHEMA_V4, values, observed, ts, sample_kind, quality, **ident)


def writer_record_v5(values: dict, observed: dict, ts: float, sample_kind="observed", quality=(), **ident) -> dict:
    """A v5 line (v4 plus file_rename_rate, file_delete_rate, rename_ext_unique_ct) from WindowV5.compute(). Offline lab data only."""
    return _writer_record(SCHEMA_V5, values, observed, ts, sample_kind, quality, **ident)


def _writer_record(sid, values, observed, ts, sample_kind, quality, **ident) -> dict:
    names = SCHEMAS[sid][0]
    v = [float(values[n]) if observed.get(n) and _num_ok(values.get(n)) else 0.0 for n in names]
    obs = [bool(observed.get(n)) and _num_ok(values.get(n)) for n in names]
    d = {"ts": round(ts, 2), "v": v, "record_schema_version": RECORD_VERSION, "feature_schema_id": sid,
         "names_sha256": SCHEMAS[sid][1], "obs": obs, "sample_kind": sample_kind}
    if quality:
        d["quality"] = list(quality)
    d.update({k: str(x) for k, x in ident.items() if x})
    return d


def _num_ok(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x)) and abs(float(x)) <= MAX_ABS
