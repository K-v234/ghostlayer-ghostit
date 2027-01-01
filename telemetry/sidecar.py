"""Canonical sidecar record (M4.4-F, offline library only): a JSON form of a CanonicalRecord that can be stored NEXT TO an existing event row
and joined on (tenant, endpoint, event_id), the same key the de-duplication rule uses. Nothing here touches the gateway, the proto,
the storage tables or any consumer: it is the format and its compatibility rules, proven on fixtures. Additive by design: an existing row
is never rewritten, so missing-versus-zero and the clock source stop being lost without changing any stored data."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Mapping, Tuple

from .availability import Availability, Field
from .record import CanonicalRecord
from .registry import CONTRACT_VERSION, FIELD_BY_NAME

SCHEMA = "ghost.canonical.sidecar"
SCHEMA_MAJOR = 1
SCHEMA_ID = "%s.v%d" % (SCHEMA, SCHEMA_MAJOR)
MAX_NATIVE_BYTES = 64 * 1024          # a sidecar never grows without bound
_TOP = ("schema", "contract_version", "tenant_id", "endpoint_id", "event_id", "native_type", "canonical_type", "native_payload", "fields")


def sidecar_key(tenant_id: str, endpoint_id: str, event_id: str) -> Tuple[str, str, str]:
    for v in (tenant_id, endpoint_id, event_id):
        if not isinstance(v, str) or not v:
            raise ValueError("tenant_id, endpoint_id and event_id are all required (the join key)")
    return (tenant_id, endpoint_id, event_id)


def to_sidecar(rec: CanonicalRecord, tenant_id: str, endpoint_id: str, event_id: str) -> Dict[str, Any]:
    sidecar_key(tenant_id, endpoint_id, event_id)
    native = json.dumps(rec.native_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(native.encode("utf-8")) > MAX_NATIVE_BYTES:
        raise ValueError("native payload exceeds the sidecar size limit")
    fields = {}
    for name in sorted(FIELD_BY_NAME):
        f = rec.get(name)          # a field the record lacks is written as MISSING, never omitted and never zero
        d: Dict[str, Any] = {"state": f.state.value, "provenance": f.provenance}
        if f.has_value:
            d["value"] = f.value
        if f.native_name is not None:
            d["native_name"] = f.native_name
        if f.note is not None:
            d["note"] = f.note
        fields[name] = d
    return {"schema": SCHEMA_ID, "contract_version": rec.contract_version, "tenant_id": tenant_id, "endpoint_id": endpoint_id,
            "event_id": event_id, "native_type": rec.native_type, "canonical_type": rec.canonical_type,
            "native_payload": json.loads(native), "fields": fields}


def from_sidecar(d: Mapping[str, Any]) -> CanonicalRecord:
    """Rebuild a record. Refuses an unknown schema major, a bad state, and any field not in the contract; ignores unknown TOP-LEVEL keys
    (a newer minor may add them); never guesses a missing field."""
    if not isinstance(d, Mapping):
        raise TypeError("sidecar must be a mapping")
    schema = d.get("schema")
    if not isinstance(schema, str) or not schema.startswith(SCHEMA + ".v"):
        raise ValueError("not a canonical sidecar")
    try:
        major = int(schema.rsplit(".v", 1)[1])
    except ValueError:
        raise ValueError("bad schema version")
    if major != SCHEMA_MAJOR:
        raise ValueError("unsupported sidecar major version %d" % major)
    sidecar_key(d.get("tenant_id"), d.get("endpoint_id"), d.get("event_id"))
    nt = d.get("native_type")
    if not isinstance(nt, str) or not nt:
        raise ValueError("native_type required")
    payload = d.get("native_payload")
    if not isinstance(payload, Mapping):
        raise ValueError("native_payload required")
    raw = d.get("fields")
    if not isinstance(raw, Mapping):
        raise ValueError("fields required")
    fields: Dict[str, Field] = {}
    for name, fd in raw.items():
        if name not in FIELD_BY_NAME:
            raise ValueError("field not in the contract: %s" % name)
        if not isinstance(fd, Mapping):
            raise ValueError("bad field entry: %s" % name)
        try:
            state = Availability(fd.get("state"))
        except ValueError:
            raise ValueError("bad availability state for %s" % name)
        fields[name] = Field(state, fd.get("value"), provenance=fd.get("provenance", "native"),
                             native_name=fd.get("native_name"), note=fd.get("note"))
    rec = CanonicalRecord(nt, dict(payload), fields, contract_version=str(d.get("contract_version", CONTRACT_VERSION)))
    return rec


def registry_drift(d: Mapping[str, Any]) -> bool:
    """True when the canonical_type stored in a sidecar differs from what today's registry gives for its native_type. Not an error: the
    registry grows (a type without a canonical name today may get one), and old sidecars must still decode. A reader that cares
    compares this, and the stored native_type is always authoritative."""
    return d.get("canonical_type") != CanonicalRecord(str(d.get("native_type", "")), {}).canonical_type


def digest(sidecar: Mapping[str, Any]) -> str:
    """Deterministic sha256 of the canonical JSON form (sorted keys, no spaces)."""
    return hashlib.sha256(json.dumps(sidecar, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
