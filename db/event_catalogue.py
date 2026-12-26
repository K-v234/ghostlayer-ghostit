"""PostgreSQL access for the Parquet partition catalogue (table event_files).

Every function takes a connection from ghostit_db.connect() (dict rows); commit is the caller's `with`.
"""

_COLS = "path, kind, partition_hour, rows, min_id, max_id, min_received, max_received, bytes"


def register_file(conn, r: dict) -> bool:
    """True if the file was new."""
    return conn.execute(
        "INSERT INTO event_files (" + _COLS + ") VALUES (%(path)s, %(kind)s, %(partition_hour)s, %(rows)s, "
        "%(min_id)s, %(max_id)s, %(min_received)s, %(max_received)s, %(bytes)s) "
        "ON CONFLICT (path) DO NOTHING", r).rowcount == 1


def known_paths(conn, since=None) -> set:
    if since is None:
        rows = conn.execute("SELECT path FROM event_files").fetchall()
    else:
        rows = conn.execute("SELECT path FROM event_files WHERE partition_hour >= %s", (since,)).fetchall()
    return {r["path"] for r in rows}


def backoff_seconds(attempts, base=30, cap=3600):
    """Wait before the next try: base * 2^attempts, capped. The jitter (x0.5..1.5) is applied in the query so files do not retry in step."""
    return min(cap, base * (2 ** max(0, attempts)))


def todo(conn, limit=50, max_attempts=10):
    """Files due to ship, oldest first. A failed file is due again only after its backoff (with jitter); after max_attempts it is
    left alone until an operator replays it (see requeue / `event_shipper.py replay`)."""
    return conn.execute(
        "SELECT path, kind, partition_hour, rows, attempts FROM event_files "
        "WHERE state IN ('pending', 'failed') AND attempts < %s "
        "AND (last_attempt_at IS NULL OR last_attempt_at + (LEAST(3600, 30 * power(2, attempts)) * (0.5 + random()) * interval '1 second') <= now()) "
        "ORDER BY partition_hour, path LIMIT %s",
        (max_attempts, limit)).fetchall()


def dead(conn, max_attempts=10):
    """Files that gave up (every attempt used): they need a person and then a replay."""
    return conn.execute("SELECT path, attempts, last_error FROM event_files WHERE state = 'failed' AND attempts >= %s ORDER BY partition_hour, path",
                        (max_attempts,)).fetchall()


def mark_shipped(conn, path):
    conn.execute("UPDATE event_files SET state = 'shipped', shipped_at = now(), last_error = NULL "
                 "WHERE path = %s", (path,))


def mark_failed(conn, path, error):
    conn.execute("UPDATE event_files SET state = 'failed', attempts = attempts + 1, last_attempt_at = now(), last_error = %s "
                 "WHERE path = %s", (str(error)[:500], path))


def requeue(conn, path):
    conn.execute("UPDATE event_files SET state = 'pending', attempts = 0, last_attempt_at = NULL, last_error = NULL WHERE path = %s", (path,))


def requeue_dead(conn, max_attempts=10) -> int:
    return conn.execute("UPDATE event_files SET state = 'pending', attempts = 0, last_attempt_at = NULL, last_error = NULL "
                        "WHERE state = 'failed' AND attempts >= %s", (max_attempts,)).rowcount


def totals(conn) -> list:
    """Per kind and state: files, rows, bytes."""
    return conn.execute(
        "SELECT kind, state, count(*) AS files, coalesce(sum(rows), 0)::bigint AS rows, "
        "coalesce(sum(bytes), 0)::bigint AS bytes FROM event_files GROUP BY kind, state ORDER BY kind, state"
    ).fetchall()


def shipped_rows(conn) -> int:
    return conn.execute("SELECT coalesce(sum(rows), 0)::bigint AS n FROM event_files WHERE state = 'shipped'"
                        ).fetchone()["n"]


def max_event_id(conn):
    return conn.execute("SELECT max(max_id) AS m FROM event_files WHERE state <> 'deleted'").fetchone()["m"]


def old_files(conn, cutoff, kind):
    """Files whose hour is before `cutoff` (timestamptz) and are safe to delete (already shipped)."""
    return conn.execute("SELECT path FROM event_files WHERE kind = %s AND state = 'shipped' "
                        "AND partition_hour < %s ORDER BY partition_hour", (kind, cutoff)).fetchall()


def mark_deleted(conn, path):
    conn.execute("UPDATE event_files SET state = 'deleted' WHERE path = %s", (path,))
