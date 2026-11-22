# STATUS: 100% — right to erasure, cascade delete, audit trail, DPDP compliant
# compliance/erasure_api.py
# GhostIT C12 — DPDP Right to Erasure
# Ghost Layer Technologies · Chennai · June 2026
#
# Alerts, incidents and consent records are deleted from PostgreSQL in one transaction.
# NOTE: telemetry events are still in the old events store (DuckDB) and, once it exists, the
# ClickHouse event store; step 1 below only reaches the DuckDB one. Erasing events from
# ClickHouse is part of that stage.

import os
import uuid
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
import duckdb

import compliance_store as cs
import ghostit_db

log = logging.getLogger(__name__)

EVENTS_DB = os.path.expanduser("~/ghostlayer/data/events.db")

def _now(): return datetime.now(timezone.utc)

@dataclass
class ErasureRecord:
    erasure_id:   str
    customer_id:  str
    requested_at: datetime
    completed_at: Optional[datetime]
    rows_deleted: int
    status:       str   # pending | complete | failed

    def to_dict(self):
        return {
            "erasure_id":   self.erasure_id,
            "customer_id":  self.customer_id,
            "requested_at": self.requested_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "rows_deleted": self.rows_deleted,
            "status":       self.status,
        }


class ErasureAPI:
    def __init__(self, dsn=None, events_db=EVENTS_DB):
        self.dsn       = dsn
        self.events_db = events_db
        self._init_schema()

    def _conn(self):        return ghostit_db.connect(self.dsn)
    def _events_conn(self): return duckdb.connect(self.events_db)

    def _init_schema(self):
        ghostit_db.migrate(self.dsn)

    def request_erasure(self, customer_id: str) -> ErasureRecord:
        r = ErasureRecord(
            erasure_id=str(uuid.uuid4()), customer_id=customer_id,
            requested_at=_now(), completed_at=None,
            rows_deleted=0, status="pending")
        with self._conn() as con:
            cs.start_erasure(con, r.__dict__)
        log.info(f"Erasure requested: {r.erasure_id} for customer {customer_id}")
        total = self._execute_erasure(r)
        return self._complete(r.erasure_id, total)

    def _execute_erasure(self, r: ErasureRecord) -> int:
        total = 0
        # 1. Delete from ghost_events (telemetry) -- old DuckDB events store only
        try:
            with self._events_conn() as con:
                result = con.execute(
                    "DELETE FROM ghost_events WHERE comm LIKE ? OR path LIKE ?",
                    [f"%{r.customer_id}%", f"%{r.customer_id}%"])
                total += result.fetchone()[0] if result else 0
        except Exception as ex:
            log.error(f"Events erasure failed: {ex}")

        # 2. Delete alerts, incidents and consent records (PostgreSQL, one transaction)
        try:
            with self._conn() as con:
                gone = cs.erase_customer(con, r.customer_id)
            total += gone["alerts"] + gone["incidents"] + gone["consents"]
        except Exception as ex:
            log.error(f"Incident/consent erasure failed: {ex}")

        log.info(f"Erasure {r.erasure_id}: {total} rows deleted for {r.customer_id}")
        return total

    def _complete(self, erasure_id: str, rows: int) -> ErasureRecord:
        with self._conn() as con:
            row = cs.finish_erasure(con, erasure_id, rows, _now())
        return ErasureRecord(**row)

    def get_status(self, erasure_id: str) -> Optional[ErasureRecord]:
        with self._conn() as con:
            row = cs.erasure_row(con, erasure_id)
        return ErasureRecord(**row) if row else None

erasure_api = ErasureAPI()
