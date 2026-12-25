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


# Two files already share the prefix 0008 and are applied in every existing database (in name order). That is the only duplicate allowed.
LEGACY_DUPLICATE_PREFIXES = {"0008"}


def check_prefixes(stems, legacy=LEGACY_DUPLICATE_PREFIXES):
    """REL-12: a new migration must not reuse a number. Two branches that both add 0017_* would otherwise apply in name order,
    silently, and differently from what either author tested. Raises RuntimeError naming the clash."""
    seen = {}
    for st in sorted(stems):
        prefix = st.split("_", 1)[0]
        if not prefix.isdigit():
            raise RuntimeError("migration %s does not start with a number" % st)
        if prefix in seen and prefix not in legacy:
            raise RuntimeError("migrations %s and %s share the number %s: renumber the newer one" % (seen[prefix], st, prefix))
        seen.setdefault(prefix, st)


def _take_lock(c, wait_s):
    """REL-11: wait for the migration lock, but not forever. A migrator that hangs on a stuck session now fails with a clear message."""
    import time as _t
    deadline = _t.monotonic() + wait_s
    while True:
        if c.execute("SELECT pg_try_advisory_lock(%s)", (_LOCK_KEY,)).fetchone()[0]:
            return
        if _t.monotonic() >= deadline:
            raise RuntimeError("another session holds the migration lock (waited %ds); is a migration still running?" % wait_s)
        _t.sleep(0.5)


def migrate(dsn_: str = None, lock_wait_s: float = None) -> list:
    """Apply db/migrations/*.sql in order, each in one transaction. Returns the versions applied now.
    A migration that was already applied but has since been edited is an error."""
    files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    check_prefixes([f.stem for f in files])
    applied = []
    if lock_wait_s is None:
        lock_wait_s = float(os.environ.get("GHOST_MIGRATE_LOCK_WAIT_SEC", "120"))
    with psycopg.connect(dsn_ or dsn(), autocommit=True) as c:
        _take_lock(c, lock_wait_s)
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
