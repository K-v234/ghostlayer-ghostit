# compliance/erasure_api.py
# GhostIT C12 - DPDP Right to Erasure
# Ghost Layer Technologies - Chennai
#
# What this does, store by store, and what it does not:
#   PostgreSQL   alerts, incidents, consent records, isolation cases (proposals and outcomes) and GCRF recovery records of the customer
#                (matched on tenant_id), in ONE transaction.
#   ClickHouse   every telemetry row tagged with the customer's customer_id; counted before and after, a mismatch is a failure.
#   Old DuckDB   exact customer_id match only (never a substring); reported as not present / cannot attribute when it cannot be done safely.
#   Parquet      rewrites the archive files that hold the customer's rows (db/parquet_erase.py), when configured.
#   Object store every version, delete marker and manifest under the customer's prefix in the replicated archive (db/objstore_erase.py), when configured.
# NOT covered, and recorded as such on every erasure: message-broker topic retention, backups, telemetry rows that carry no customer tag
# (they are archived under _untenanted), the Parquet archive when its eraser is not configured, and the endpoint list with the command audit
# (kept as security records). Breach records and the erasure audit trail are kept: legal records.
# The record is 'complete' only if every store that is configured succeeded; otherwise 'failed' with the per-store detail.

import os
import re
import uuid
import logging
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import compliance_store as cs
import ghostit_db

log = logging.getLogger(__name__)

EVENTS_DB = os.path.expanduser("~/ghostlayer/data/events.db")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
RESERVED = {"default", "_all_"}          # unattributed data and the operator scope are never an erasure target
NOT_COVERED = [
    "Parquet archive (the Parquet eraser is not configured in this service, so archive files were not rewritten)",
    "message-broker topic retention (events expire with the topic retention period)",
    "backups",
    "telemetry rows that carry no customer tag",
    "federated model weights already aggregated (the signed updates and client registrations are deleted; contributions to a published model cannot be un-learned)",
    "detector_state, fl_events/fl_privacy and other tables with no tenant column (see docs/production_readiness/data_catalog.yml)",
    "endpoint list and command audit (kept as security records: which machines were enrolled and which signed commands were sent to them)",
]


def _now(): return datetime.now(timezone.utc)


def check_customer_id(customer_id):
    if not isinstance(customer_id, str) or not _ID.match(customer_id) or customer_id.lower() in RESERVED:
        raise ValueError("not a valid customer id for erasure")
    return customer_id


def _lit(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


class _Ch:
    """Minimal ClickHouse HTTP client (no extra packages needed): command(sql) and scalar(sql)."""
    def __init__(self, host, port, user, password, database, timeout):
        self.url, self.user, self.password, self.db, self.timeout = "http://%s:%s/" % (host, port), user, password, database, timeout

    @classmethod
    def from_env(cls):
        pw = os.environ.get("GHOST_CH_PASSWORD")
        if not pw:
            return None
        return cls(os.environ.get("GHOST_CH_HOST", "clickhouse"), os.environ.get("GHOST_CH_PORT", "8123"), os.environ.get("GHOST_CH_USER", "ghostit"), pw,
                   os.environ.get("GHOST_CH_DATABASE") or os.environ.get("GHOST_CH_DB", "ghostit"), int(os.environ.get("GHOST_CH_ERASE_TIMEOUT", "900")))

    ATTEMPTS, BACKOFF = 3, (1.0, 3.0)   # transient 5xx / connection errors only; both calls are safe to repeat

    def _post(self, sql):
        req = urllib.request.Request(self.url, data=sql.encode(), method="POST",
                                     headers={"X-ClickHouse-User": self.user, "X-ClickHouse-Key": self.password, "X-ClickHouse-Database": self.db})
        import time
        last = None
        for attempt in range(self.ATTEMPTS):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return r.read().decode()
            except urllib.error.HTTPError as ex:
                if ex.code < 500:
                    raise
                last = ex
            except (urllib.error.URLError, ConnectionError) as ex:
                if isinstance(getattr(ex, "reason", None), TimeoutError):
                    raise                                              # a timed-out 900 s delete is not retried blindly
                last = ex
            if attempt < self.ATTEMPTS - 1:
                time.sleep(self.BACKOFF[min(attempt, len(self.BACKOFF) - 1)])
        raise last

    def command(self, sql): self._post(sql)
    def scalar(self, sql): return self._post(sql + " FORMAT TabSeparated").strip().split("\n")[0]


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
    def __init__(self, dsn=None, events_db=EVENTS_DB, ch=None):
        self.dsn       = dsn
        self.events_db = events_db
        self._ch       = ch
        self._init_schema()

    def _conn(self):        return ghostit_db.connect(self.dsn)

    def _events_conn(self):
        import duckdb
        return duckdb.connect(self.events_db)

    def _clickhouse(self):
        return self._ch if self._ch is not None else _Ch.from_env()

    def _init_schema(self):
        ghostit_db.migrate(self.dsn)

    def request_erasure(self, customer_id: str) -> ErasureRecord:
        check_customer_id(customer_id)
        r = ErasureRecord(
            erasure_id=str(uuid.uuid4()), customer_id=customer_id,
            requested_at=_now(), completed_at=None,
            rows_deleted=0, status="pending")
        with self._conn() as con:
            cs.start_erasure(con, r.__dict__)
        log.info(f"Erasure requested: {r.erasure_id} for customer {customer_id}")
        total, detail = self._execute_erasure(r)
        return self._complete(r.erasure_id, total, detail)

    def create_erasure(self, customer_id: str) -> ErasureRecord:
        """Step 1 of the two-person flow: validates and records the erasure as pending, runs nothing."""
        check_customer_id(customer_id)
        r = ErasureRecord(
            erasure_id=str(uuid.uuid4()), customer_id=customer_id,
            requested_at=_now(), completed_at=None,
            rows_deleted=0, status="pending")
        with self._conn() as con:
            cs.start_erasure(con, r.__dict__)
        log.info(f"Erasure created (awaiting execution): {r.erasure_id} for customer {customer_id}")
        return r

    def run_erasure(self, r: ErasureRecord) -> ErasureRecord:
        """Step 2: runs an erasure created by create_erasure (after the second operator approved)."""
        total, detail = self._execute_erasure(r)
        return self._complete(r.erasure_id, total, detail)

    def retry_failed(self, limit=20):
        """Re-runs erasures that ended 'failed' or were started and never finished (process died; pending + running mark older than 30 min). Safe to repeat: each step deletes only what is still present. Rows deleted by the earlier
        run are kept in the total. A pending record WITHOUT a running mark is NOT touched: it may be waiting for the second operator's approval."""
        out = []
        with self._conn() as con:
            rows = cs.failed_erasures(con, limit)
        for row in rows:
            r = ErasureRecord(**row)
            total, detail = self._execute_erasure(r)
            out.append(self._complete(r.erasure_id, total + (r.rows_deleted or 0), detail))
        return out

    # ---- one method per store; each returns (detail, rows) and never raises
    def _erase_postgres(self, cid):
        try:
            with self._conn() as con:
                gone = cs.erase_customer(con, cid)
            return {"status": "done", **gone}, sum(gone.values())
        except Exception as ex:
            log.error(f"PostgreSQL erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _erase_parquet(self, cid):
        """Rewrites the archive files that hold the customer's rows (db/parquet_erase.py). Runs BEFORE ClickHouse: files written before
        customer tagging are matched through ClickHouse's customer tags. Rows are counted in the ClickHouse figure, not here."""
        root = os.environ.get("GHOST_PARQUET_ROOT", "/data/parquet")
        if not os.path.isdir(root):
            return {"status": "not_configured"}, 0
        try:
            import parquet_erase
            with self._conn() as con:
                res = parquet_erase.erase_customer(root, con, self._clickhouse(), cid)
            return res, 0
        except ImportError as ex:
            return {"status": "failed", "reason": "the Parquet eraser cannot run in this service: " + str(ex)[:200]}, 0
        except Exception as ex:
            log.error(f"Parquet erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _erase_objstore(self, cid):
        """Deletes every object version under <customer>/ in the archive bucket (db/objstore_erase.py); a failure makes the record failed."""
        cfg = os.environ.get("GHOST_OBJSTORE_S3", "/run/secrets/objstore_s3.json")
        if not os.path.exists(cfg):
            return {"status": "not_configured"}, 0
        try:
            import objstore_erase
            return objstore_erase.erase_from_config(cfg, cid), 0
        except ImportError as ex:
            return {"status": "failed", "reason": "the object-store eraser cannot run in this service: " + str(ex)[:200]}, 0
        except Exception as ex:
            log.error(f"Object-store erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _erase_clickhouse(self, cid):
        try:
            ch = self._clickhouse()
            if ch is None:
                return {"status": "not_configured"}, 0
            count = "SELECT count() FROM ghost_events WHERE customer_id = " + _lit(cid)
            before = int(ch.scalar(count))
            if before:
                ch.command("ALTER TABLE ghost_events DELETE WHERE customer_id = " + _lit(cid) + " SETTINGS mutations_sync = 1")
            left = int(ch.scalar(count))
            if left:
                return {"status": "failed", "reason": "%d rows still present after the delete" % left, "rows": before - left}, before - left
            return {"status": "done", "rows": before}, before
        except Exception as ex:
            log.error(f"ClickHouse erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _erase_provenance(self, cid):
        """Causal-engine provenance store (DuckDB): rows whose scope starts with '<customer>:'. Rows written before scoping (no scope) cannot be
        attributed to a customer: they are counted and reported as a gap, never silently kept or deleted."""
        path = os.environ.get("PROVENANCE_DB_PATH", "")
        if not path or not os.path.exists(path):
            return {"status": "not_configured"}, 0
        try:
            import duckdb
            con = duckdb.connect(path)
            try:
                pre = cid + ":"
                e = con.execute("SELECT count(*) FROM prov_edges WHERE starts_with(scope, ?)", [pre]).fetchone()[0]
                n = con.execute("SELECT count(*) FROM prov_nodes WHERE starts_with(scope, ?)", [pre]).fetchone()[0]
                con.execute("DELETE FROM prov_edges WHERE starts_with(scope, ?)", [pre])
                con.execute("DELETE FROM prov_nodes WHERE starts_with(scope, ?)", [pre])
                left = con.execute("SELECT (SELECT count(*) FROM prov_nodes WHERE starts_with(scope, ?)) + (SELECT count(*) FROM prov_edges WHERE starts_with(scope, ?))", [pre, pre]).fetchone()[0]
                un = con.execute("SELECT (SELECT count(*) FROM prov_nodes WHERE scope IS NULL) + (SELECT count(*) FROM prov_edges WHERE scope IS NULL)").fetchone()[0]
            finally:
                con.close()
            if left:
                return {"status": "failed", "reason": "%d provenance rows still present" % left}, 0
            return {"status": "done", "nodes": n, "edges": e, "unattributable_rows": un}, n + e
        except Exception as ex:
            log.error(f"Provenance erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _erase_legacy_events(self, cid):
        import duckdb
        if not os.path.exists(self.events_db):
            return {"status": "not_present"}, 0                      # no old events store on this deployment
        try:
            with self._events_conn() as con:
                n = con.execute("SELECT count(*) FROM ghost_events WHERE customer_id = ?", [cid]).fetchone()[0]
                if n:
                    con.execute("DELETE FROM ghost_events WHERE customer_id = ?", [cid])
            return {"status": "done", "rows": n}, n
        except duckdb.CatalogException:
            return {"status": "not_present"}, 0                      # no old events store on this deployment
        except duckdb.BinderException:
            return {"status": "cannot_attribute", "reason": "the old events table has no customer_id column"}, 0
        except Exception as ex:
            log.error(f"Old events erasure failed: {ex}")
            return {"status": "failed", "reason": str(ex)[:300]}, 0

    def _execute_erasure(self, r: ErasureRecord):
        with self._conn() as con:
            cs.mark_erasure_running(con, r.erasure_id)
        pg, n1 = self._erase_postgres(r.customer_id)
        pqd, _ = self._erase_parquet(r.customer_id)
        obj, _ = self._erase_objstore(r.customer_id)
        chd, n2 = self._erase_clickhouse(r.customer_id)
        old, n3 = self._erase_legacy_events(r.customer_id)
        prov, n4 = self._erase_provenance(r.customer_id)
        detail = {"postgres": pg, "clickhouse": chd, "legacy_events": old, "not_covered": NOT_COVERED}
        if pqd.get("status") != "not_configured":
            detail["parquet"] = pqd
            if pqd.get("status") == "done":
                detail["not_covered"] = [x for x in NOT_COVERED if not x.startswith("Parquet archive")]
        if obj.get("status") != "not_configured":
            detail["object_store"] = obj
        if prov.get("status") != "not_configured":
            detail["provenance"] = prov
        # A store that was not reached or could not attribute rows is listed here, so a 'complete' record never hides a gap.
        detail["gaps"] = sorted(k for k, v in {"postgres": pg, "clickhouse": chd, "legacy_events": old, "parquet": pqd,
                                                "object_store": obj, "provenance": prov}.items()
                                if isinstance(v, dict) and v.get("status") in ("not_configured", "cannot_attribute")
                                or (k == "provenance" and v.get("unattributable_rows")))
        total = n1 + n2 + n3 + n4
        log.info(f"Erasure {r.erasure_id}: {total} rows deleted for {r.customer_id}; {[(k, v['status']) for k, v in detail.items() if k not in ('not_covered', 'gaps')]}")
        return total, detail

    def _complete(self, erasure_id: str, rows: int, detail: dict) -> ErasureRecord:
        failed = any(isinstance(v, dict) and v.get("status") == "failed" for v in detail.values())
        with self._conn() as con:
            row = cs.finish_erasure(con, erasure_id, rows, _now(), "failed" if failed else "complete", detail)
        return ErasureRecord(**row)

    def get_status(self, erasure_id: str) -> Optional[ErasureRecord]:
        with self._conn() as con:
            row = cs.erasure_row(con, erasure_id)
        return ErasureRecord(**row) if row else None


_singleton = None

def __getattr__(name):
    """Lazy singleton: no DB connection/migration at import time."""
    global _singleton
    if name == "erasure_api":
        if _singleton is None:
            _singleton = ErasureAPI()
        return _singleton
    raise AttributeError(name)
