"""Ghost IT PostgreSQL access: connection helpers and versioned migrations.

Environment:
  GHOST_PG_DSN       full connection string (wins if set), or
  GHOST_PG_HOST (postgres) / GHOST_PG_PORT (5432) / GHOST_PG_USER (ghostit) /
  GHOST_PG_DB (ghostit) / GHOST_PG_PASSWORD (required)
  GHOST_PG_POOL      pool size, default 8
CLI:  python ghostit_db.py migrate
"""
import hashlib
import os
import pathlib
import sys
from urllib.parse import quote

import psycopg
from psycopg.rows import dict_row

MIGRATIONS_DIR = pathlib.Path(
    os.environ.get("GHOST_PG_MIGRATIONS", str(pathlib.Path(__file__).parent / "migrations")))
_LOCK_KEY = 0x67686F73          # advisory lock so two services never migrate at once
_pool = None


def dsn() -> str:
    d = os.environ.get("GHOST_PG_DSN")
    if d:
        return d
    pw = os.environ.get("GHOST_PG_PASSWORD")
    if not pw:
        raise RuntimeError("set GHOST_PG_DSN or GHOST_PG_PASSWORD")
    return "postgresql://%s:%s@%s:%s/%s" % (
        os.environ.get("GHOST_PG_USER", "ghostit"), quote(pw, safe=""),
        os.environ.get("GHOST_PG_HOST", "postgres"), os.environ.get("GHOST_PG_PORT", "5432"),
        os.environ.get("GHOST_PG_DB", "ghostit"))


def connect(dsn_: str = None):
    """One connection, dict rows. Use as a context manager: commits on success, rolls back on error."""
    return psycopg.connect(dsn_ or dsn(), row_factory=dict_row)


def pool():
    """Process-wide connection pool (services). `with pool().connection() as conn:` commits on exit."""
    global _pool
    if _pool is None:
        from psycopg_pool import ConnectionPool
        _pool = ConnectionPool(dsn(), min_size=0, max_size=int(os.environ.get("GHOST_PG_POOL", "8")),
                               timeout=float(os.environ.get("GHOST_PG_TIMEOUT", "5")),
                               kwargs={"row_factory": dict_row},
                               check=ConnectionPool.check_connection, open=True)
    return _pool


def migrate(dsn_: str = None) -> list:
    """Apply db/migrations/*.sql in order, each in one transaction. Returns the versions applied now.
    A migration that was already applied but has since been edited is an error."""
    files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    applied = []
    with psycopg.connect(dsn_ or dsn(), autocommit=True) as c:
        c.execute("SELECT pg_advisory_lock(%s)", (_LOCK_KEY,))
        try:
            c.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                      "version text PRIMARY KEY, checksum text NOT NULL, "
                      "applied_at timestamptz NOT NULL DEFAULT now())")
            done = {r[0]: r[1] for r in c.execute("SELECT version, checksum FROM schema_migrations")}
            for f in files:
                sql = f.read_text()
                ck = hashlib.sha256(sql.encode()).hexdigest()
                if f.stem in done:
                    if done[f.stem] != ck:
                        raise RuntimeError("migration %s was changed after it was applied" % f.stem)
                    continue
                with c.transaction():
                    c.execute(sql)
                    c.execute("INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)",
                              (f.stem, ck))
                applied.append(f.stem)
        finally:
            c.execute("SELECT pg_advisory_unlock(%s)", (_LOCK_KEY,))
    return applied


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "migrate":
        a = migrate()
        print("applied:", ", ".join(a) if a else "nothing (up to date)")
    else:
        sys.exit("usage: ghostit_db.py migrate")
