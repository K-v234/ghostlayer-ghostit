# STATUS: 100% — consent records CRUD, PostgreSQL storage, REST-ready
# compliance/consent_api.py
# GhostIT C12 — DPDP Consent Management
# Ghost Layer Technologies · Chennai · June 2026

import json
import uuid
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import compliance_store as cs
import ghostit_db

def _now() -> datetime:
    return datetime.now(timezone.utc)

@dataclass
class ConsentRecord:
    consent_id:   str
    customer_id:  str
    entity:       str        # endpoint hostname or user
    purpose:      str        # "endpoint_monitoring" | "behavioral_ai" | "federated_learning"
    granted:      bool
    granted_at:   datetime
    expires_at:   Optional[datetime]
    revoked_at:   Optional[datetime] = None

    def to_dict(self):
        return {
            "consent_id":  self.consent_id,
            "customer_id": self.customer_id,
            "entity":      self.entity,
            "purpose":     self.purpose,
            "granted":     self.granted,
            "granted_at":  self.granted_at.isoformat(),
            "expires_at":  self.expires_at.isoformat() if self.expires_at else None,
            "revoked_at":  self.revoked_at.isoformat() if self.revoked_at else None,
        }


class ConsentStore:
    def __init__(self, dsn=None):
        self.dsn = dsn
        self._init_schema()

    def _conn(self): return ghostit_db.connect(self.dsn)

    def _init_schema(self):
        ghostit_db.migrate(self.dsn)

    def grant(self, customer_id: str, entity: str, purpose: str,
              expires_at: Optional[datetime] = None) -> ConsentRecord:
        r = ConsentRecord(
            consent_id=str(uuid.uuid4()), customer_id=customer_id,
            entity=entity, purpose=purpose, granted=True,
            granted_at=_now(), expires_at=expires_at)
        with self._conn() as con:
            cs.add_consent(con, r.__dict__)
        return r

    def revoke(self, consent_id: str) -> bool:
        with self._conn() as con:
            return cs.revoke_consent(con, consent_id, _now())

    def is_active(self, customer_id: str, purpose: str) -> bool:
        with self._conn() as con:
            row = cs.latest_active_consent(con, customer_id, purpose)
        if not row: return False
        if not row["granted"]: return False
        if row["expires_at"] and row["expires_at"] < _now(): return False
        return True

    def get_all(self, customer_id: str) -> list[ConsentRecord]:
        with self._conn() as con:
            rows = cs.consents_for(con, customer_id)
        return [ConsentRecord(**r) for r in rows]

_singleton = None

def __getattr__(name):
    """Lazy singleton: no DB connection/migration at import time."""
    global _singleton
    if name == "consent_store":
        if _singleton is None:
            _singleton = ConsentStore()
        return _singleton
    raise AttributeError(name)
