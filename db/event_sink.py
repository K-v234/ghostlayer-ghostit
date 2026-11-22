"""What the pipeline server talks to: ClickHouse + the Parquet catalogue, behind one small facade.

Rules: nothing here ever raises into the pipeline's hot paths (the Parquet file + WAL stay the durable copy),
and when ClickHouse or PostgreSQL is down the sink backs off for 60 s and the background loop catches up.
Environment: see events_ch.py (GHOST_CH_*) and ghostit_db.py (GHOST_PG_*); GHOST_CH_TIMEOUT seconds (default 10 here).
"""
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import event_catalogue as cat
import event_queries
import event_shipper as shipper
import events_ch
import ghostit_db

log = logging.getLogger("event_sink")
FAIL_BACKOFF = 60
LOOP_SECONDS = 30
LOCK_WAIT = 2.0

_lock = threading.RLock()
_client = None
_ready = False
_down_until = 0.0
_bytes_cache = (0.0, None)


def set_client(c):
    """Tests: swap the ClickHouse client."""
    global _client, _ready, _down_until
    _client, _ready, _down_until = c, False, 0.0


def reset_backoff():
    global _down_until
    _down_until = 0.0


def _ch():
    global _client
    if _client is None:
        os.environ.setdefault("GHOST_CH_TIMEOUT", "10")
        _client = events_ch.connect()
    return _client


def _ensure():
    """Create/upgrade both schemas once per process (needs both databases)."""
    global _ready
    if not _ready:
        ghostit_db.migrate()
        events_ch.migrate(_ch())
        _ready = True


def available() -> bool:
    return time.monotonic() >= _down_until


def _trip(ex):
    global _down_until
    _down_until = time.monotonic() + FAIL_BACKOFF
    log.warning("event sink backing off %ds: %s", FAIL_BACKOFF, ex)


def ship_written(root, path, events) -> bool:
    """Call right after the Parquet file `path` is on disk; `events` are the dicts it was written from
    (same order). Ships the file to ClickHouse now with the host/agent/customer fields the Parquet schema lacks.
    True if shipped; False means it stays pending for the background loop."""
    if not available():
        return False
    if not _lock.acquire(timeout=LOCK_WAIT):
        return False                                    # the loop is busy; this file stays pending
    try:
        rel = os.path.relpath(path, root)
        kind, hour = shipper.parse_rel(rel)
        extras = {"host": [e.get("host", "linux") for e in events],
                  "agent": [e.get("agent", "") for e in events],
                  "customer_id": [e.get("customer_id", "") for e in events],
                  "machine_id": [e.get("machine_id", "") for e in events]}
        _ensure()
        shipper.ingest_file(_ch(), root, rel, kind, hour, extras)
        return True
    except Exception as ex:
        _trip(ex)
        return False
    finally:
        _lock.release()


def _loop(root):
    time.sleep(5)
    while True:
        if available():
            try:
                with _lock:
                    _ensure()
                    r = shipper.run_once(_ch(), root, max_seconds=15)
                if r["registered"] or r["shipped_files"] or r["failed_files"]:
                    log.info("event shipper: %s", r)
            except Exception as ex:
                _trip(ex)
        time.sleep(LOOP_SECONDS)


def start_background(root):
    t = threading.Thread(target=_loop, args=(root,), daemon=True, name="event-shipper")
    t.start()
    return t


def history(**kw) -> list:
    return event_queries.history(_ch(), **kw)


def max_event_id():
    """Highest event id seen in ClickHouse or the catalogue, or None."""
    best = []
    try:
        best.append(event_queries.max_id(_ch()))
    except Exception as ex:
        log.warning("max id from ClickHouse failed: %s", ex)
    try:
        with ghostit_db.connect() as con:
            best.append(cat.max_event_id(con))
    except Exception as ex:
        log.warning("max id from catalogue failed: %s", ex)
    best = [b for b in best if b]
    return max(best) if best else None


def catalogue_bytes(max_age=30.0):
    """Total size of Parquet files still on disk, from the catalogue (cached); None if unavailable."""
    global _bytes_cache
    at, val = _bytes_cache
    if val is not None and time.monotonic() - at < max_age:
        return val
    try:
        with ghostit_db.connect() as con:
            val = int(con.execute("SELECT coalesce(sum(bytes), 0)::bigint AS n FROM event_files "
                                  "WHERE state <> 'deleted'").fetchone()["n"])
        _bytes_cache = (time.monotonic(), val)
        return val
    except Exception:
        return None


def retention(root, raw_days=90, alert_days=365, now=None):
    """Delete shipped Parquet files past retention, using the catalogue (no directory walk).
    Returns the number deleted, or None if the catalogue is unavailable."""
    now = now or datetime.now(timezone.utc)
    deleted = 0
    try:
        for kind, days in (("raw", raw_days), ("alert", alert_days)):
            with ghostit_db.connect() as con:
                old = [r["path"] for r in cat.old_files(con, now - timedelta(days=days), kind)]
            for rel in old:
                p = os.path.join(root, rel)
                try:
                    os.remove(p)
                except FileNotFoundError:
                    pass
                with ghostit_db.connect() as con:
                    cat.mark_deleted(con, rel)
                deleted += 1
                d = os.path.dirname(p)
                while d.startswith(root) and d != root.rstrip("/"):      # drop hour/day/month dirs left empty
                    try:
                        os.rmdir(d)
                    except OSError:
                        break
                    d = os.path.dirname(d)
        return deleted
    except Exception as ex:
        log.warning("catalogue retention failed: %s", ex)
        return None
