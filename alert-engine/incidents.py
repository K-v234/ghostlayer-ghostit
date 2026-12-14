# STATUS: 100% — incident storage (PostgreSQL)
# alert-engine/incidents.py
# GhostIT C17 — Incident Storage
# Ghost Layer Technologies · Chennai
#
# Incidents and alerts live in PostgreSQL (db/migrations), the single store for every
# service. Before this, detection wrote one DuckDB file while the dashboard read another.
#
# Writes never raise into the correlator: if PostgreSQL is unreachable the rows are kept
# in a bounded in-memory spill queue and replayed, in order, when it comes back.
import collections
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import psycopg
from psycopg.rows import dict_row

import ghostit_db
import stores
from weights import AlertSource, Severity
from apt_window import now_utc

log = logging.getLogger(__name__)


@dataclass
class RawAlert:
    alert_id:   str
    source:     AlertSource
    severity:   Severity
    ts:         datetime
    pid:        int = 0
    host:       str = ""
    comm:       str = ""
    reason:     str = ""
    event_type: str = ""
    raw_json:   str = "{}"

    @classmethod
    def create(cls, source, severity, pid=0, host="", comm="",
               reason="", event_type="", raw_json="{}"):
        return cls(
            alert_id=str(uuid.uuid4()), source=source, severity=severity,
            ts=now_utc(), pid=pid, host=host, comm=comm,
            reason=reason, event_type=event_type, raw_json=raw_json,
        )

@dataclass
class Incident:
    incident_id:    str
    created_at:     datetime
    updated_at:     datetime
    host:           str
    severity:       Severity
    confidence:     float
    window_type:    str
    tactic_id:      str
    tactic_name:    str
    technique_id:   str
    technique_name: str
    alert_count:    int
    alert_ids:      list = field(default_factory=list)
    sources:        list = field(default_factory=list)
    summary:        str  = ""
    closed:         bool = False

    def to_dict(self):
        return {
            "incident_id": self.incident_id,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "host": self.host,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "window_type": self.window_type,
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "alert_count": self.alert_count,
            "alert_ids": self.alert_ids,
            "sources": self.sources,
            "summary": self.summary,
            "closed": self.closed,
        }

class IncidentStore:
    SPILL_MAX = 5000        # rows kept in memory while PostgreSQL is unreachable
    RETRY_AFTER = 10.0      # seconds between reconnect attempts while it is down

    def __init__(self, dsn: Optional[str] = None, tenant_id: Optional[str] = None):
        self._dsn = dsn
        self._tenant = tenant_id or os.environ.get("GHOST_TENANT_ID", "default")
        self._pool = None
        self._lock = threading.Lock()
        self._spill = collections.deque()
        self._down_until = 0.0
        self._migrated = False
        self.stats = {"spilled": 0, "replayed": 0, "dropped": 0, "outages": 0}

    # ------------------------------------------------------------------ plumbing
    def _get_pool(self):
        if self._pool is None:
            from psycopg_pool import ConnectionPool
            self._pool = ConnectionPool(
                self._dsn or ghostit_db.dsn(), min_size=0, max_size=4, timeout=2.0,
                kwargs={"row_factory": dict_row}, check=ConnectionPool.check_connection, open=True)
        return self._pool

    def _ensure_schema(self):
        if not self._migrated:
            ghostit_db.migrate(self._dsn)           # idempotent, serialised by an advisory lock
            self._migrated = True

    @staticmethod
    def _is_outage(ex):
        return isinstance(ex, (psycopg.OperationalError, psycopg.InterfaceError))

    def _apply(self, conn, op, row):
        with conn.transaction():
            if op == "incident":
                stores.upsert_incident(conn, row)
                stores.settle_incident_tenant(conn, row.get("incident_id"))
            else:
                stores.upsert_alert(conn, row)
                stores.settle_incident_tenant(conn, row.get("incident_id"))

    def _spill_add(self, op, row):
        if len(self._spill) >= self.SPILL_MAX:
            self._spill.popleft()
            self.stats["dropped"] += 1
        self._spill.append((op, row))
        self.stats["spilled"] += 1

    def _write(self, op, row):
        """Persist one row, never raising. Keeps order: queued rows are replayed first."""
        with self._lock:
            if time.monotonic() < self._down_until:
                return self._spill_add(op, row)
            try:
                self._ensure_schema()
                with self._get_pool().connection() as conn:
                    while self._spill:
                        sop, srow = self._spill[0]
                        try:
                            self._apply(conn, sop, srow)
                        except psycopg.Error as ex:
                            if self._is_outage(ex):
                                raise
                            log.error("dropping a queued %s that PostgreSQL rejected: %s", sop, ex)
                            self.stats["dropped"] += 1
                        self._spill.popleft()
                        self.stats["replayed"] += 1
                    try:
                        self._apply(conn, op, row)
                    except psycopg.Error as ex:
                        if self._is_outage(ex):
                            raise
                        log.error("dropping a %s that PostgreSQL rejected: %s", op, ex)
                        self.stats["dropped"] += 1
            except Exception as ex:
                if not self._is_outage(ex):
                    log.error("incident store write failed, row dropped: %s", ex)
                    self.stats["dropped"] += 1
                    return
                if time.monotonic() >= self._down_until:
                    self.stats["outages"] += 1
                    log.error("PostgreSQL unreachable (%s): queueing incidents in memory, retrying in %.0fs",
                              type(ex).__name__, self.RETRY_AFTER)
                self._down_until = time.monotonic() + self.RETRY_AFTER
                self._spill_add(op, row)

    def _read(self, fn):
        self._ensure_schema()
        with self._get_pool().connection() as conn:
            return fn(conn)

    def close(self):
        if self._pool is not None:
            self._pool.close()
            self._pool = None

    # ------------------------------------------------------------------ writes
    def save_incident(self, i):
        self._write("incident", {
            "incident_id": i.incident_id, "tenant_id": self._tenant,
            "created_at": i.created_at, "updated_at": i.updated_at, "host": i.host,
            "severity": i.severity.value, "confidence": i.confidence,
            "window_type": i.window_type, "tactic_id": i.tactic_id, "tactic_name": i.tactic_name,
            "technique_id": i.technique_id, "technique_name": i.technique_name,
            "alert_count": i.alert_count, "alert_ids": list(i.alert_ids),
            "sources": list(i.sources), "summary": i.summary, "closed": i.closed})

    def save_alert(self, a, incident_id):
        self._write("alert", {
            "alert_id": a.alert_id, "incident_id": incident_id, "tenant_id": stores.tenant_of_alert(a.raw_json, self._tenant),
            "source": a.source.value, "severity": a.severity.value, "ts": a.ts, "pid": a.pid,
            "host": a.host, "comm": a.comm, "reason": a.reason, "event_type": a.event_type,
            "raw_json": a.raw_json})

    def close_incident(self, incident_id):
        self._read(lambda c: (stores.close_incident(c, incident_id), c.commit()))

    def is_closed(self, incident_id):
        """True or False from the stored incident; None when it is not stored or cannot be read right now.
        Never raises and never waits on a database that is already known to be down."""
        if time.monotonic() < self._down_until:
            return None
        try:
            r = self._read(lambda c: stores.get_incident(c, incident_id))
        except Exception as ex:
            if self._is_outage(ex):
                self._down_until = time.monotonic() + self.RETRY_AFTER
            return None
        return None if r is None else bool(r["closed"])

    def close_stale(self, hours=4):
        """Close open incidents older than `hours` (previous sessions). Returns how many."""
        def go(c):
            n = stores.close_stale(c, hours)
            c.commit()
            return n
        return self._read(go)

    # ------------------------------------------------------------------ reads
    def get_incident(self, incident_id):
        r = self._read(lambda c: stores.get_incident(c, incident_id))
        return self._row(r) if r else None

    def get_open_incidents(self, host="", severity=None, tactic_id="", limit=100):
        rows = self._read(lambda c: stores.open_incidents(
            c, host=host, severity=severity.value if severity else None, tactic_id=tactic_id, limit=limit))
        return [self._row(r) for r in rows]

    def get_incidents_in_range(self, start, end, host=""):
        return [self._row(r) for r in self._read(lambda c: stores.incidents_in_range(c, start, end, host))]

    def incident_count(self, closed=None):
        return self._read(lambda c: stores.incident_count(c, closed))

    @staticmethod
    def _row(r):
        return Incident(
            incident_id=r["incident_id"], created_at=r["created_at"], updated_at=r["updated_at"],
            host=r["host"], severity=Severity(r["severity"]), confidence=r["confidence"],
            window_type=r["window_type"], tactic_id=r["tactic_id"], tactic_name=r["tactic_name"],
            technique_id=r["technique_id"], technique_name=r["technique_name"],
            alert_count=r["alert_count"], alert_ids=r["alert_ids"] or [], sources=r["sources"] or [],
            summary=r["summary"], closed=r["closed"])
