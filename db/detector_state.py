"""PostgreSQL store for checkpointed detector state (table detector_state).

save_many writes every component in ONE transaction, so a restart never sees a half-written checkpoint.
load_all returns {name: {"version", "payload", "age_s"}}; age comes from the database clock.
"""
import ghostit_db
from psycopg.types.json import Jsonb


def save_many(items, conn=None):
    """items: iterable of (name, version, payload). Replaces each row and stamps saved_at."""
    items = list(items)
    if not items:
        return 0

    def _w(c):
        for name, version, payload in items:
            c.execute(
                "INSERT INTO detector_state (name, version, payload, saved_at) VALUES (%s, %s, %s, now()) "
                "ON CONFLICT (name) DO UPDATE SET version = EXCLUDED.version, payload = EXCLUDED.payload, "
                "saved_at = now()", (name, int(version), Jsonb(payload)))
        return len(items)

    if conn is not None:
        return _w(conn)
    with ghostit_db.pool().connection() as c:
        return _w(c)


def load_all(conn=None):
    sql = ("SELECT name, version, payload, EXTRACT(EPOCH FROM (now() - saved_at))::float8 AS age_s "
           "FROM detector_state")

    def _r(c):
        return {r["name"]: {"version": r["version"], "payload": r["payload"], "age_s": r["age_s"]}
                for r in c.execute(sql).fetchall()}

    if conn is not None:
        return _r(conn)
    with ghostit_db.pool().connection() as c:
        return _r(c)
