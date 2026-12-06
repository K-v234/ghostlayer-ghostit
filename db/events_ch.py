"""ClickHouse access for events: connection, versioned migrations, inserts.

Environment: GHOST_CH_HOST (clickhouse) / GHOST_CH_PORT (8123) / GHOST_CH_USER (ghostit) /
             GHOST_CH_DB (ghostit) / GHOST_CH_PASSWORD (required)
Everything here talks to a small client object with three methods, so tests can swap the engine:
    command(sql) -> None            rows(sql) -> list of tuples
    insert(table, columns, data, settings) -> None     (data = one list per column)
CLI:  python events_ch.py migrate
"""
import hashlib
import os
import pathlib
import sys

MIGRATIONS_DIR = pathlib.Path(
    os.environ.get("GHOST_CH_MIGRATIONS", str(pathlib.Path(__file__).parent / "ch_migrations")))

EVENT_COLUMNS = ["id", "ts", "received_at", "pid", "ppid", "uid", "gid", "comm", "type", "score", "alert",
                 "reasons", "file", "args", "flags", "daddr", "dport", "family", "clone_flags",
                 "dpdp_pii_flag", "integrity", "kind", "host", "agent", "customer_id", "machine_id"]
EVENT_COLUMNS_V2 = EVENT_COLUMNS + ["event_uuid", "boot_id", "monotonic_sequence", "proc_start_ns", "parent_start_ns"]
# V3 = V2 + coalesced (occurrences a coalesced record stands for, migration 0004); placed before the identity block so that block stays last
EVENT_COLUMNS_V3 = EVENT_COLUMNS + ["coalesced"] + EVENT_COLUMNS_V2[len(EVENT_COLUMNS):]


class HttpCh:
    """Production client: clickhouse-connect over HTTP."""

    def __init__(self, **kw):
        import clickhouse_connect
        pw = kw.get("password") or os.environ.get("GHOST_CH_PASSWORD")
        if not pw:
            raise RuntimeError("set GHOST_CH_PASSWORD")
        self.c = clickhouse_connect.get_client(
            host=kw.get("host") or os.environ.get("GHOST_CH_HOST", "clickhouse"),
            port=int(kw.get("port") or os.environ.get("GHOST_CH_PORT", "8123")),
            username=kw.get("user") or os.environ.get("GHOST_CH_USER", "ghostit"),
            password=pw,
            database=kw.get("database") or os.environ.get("GHOST_CH_DB", "ghostit"),
            connect_timeout=10, send_receive_timeout=int(os.environ.get("GHOST_CH_TIMEOUT", "300")),
            autogenerate_session_id=False)

    def command(self, sql):
        self.c.command(sql)

    def rows(self, sql):
        return self.c.query(sql).result_rows

    def insert(self, table, columns, data, settings=None):
        self.c.insert(table, data, column_names=columns, column_oriented=True, settings=settings or {})

    def close(self):
        self.c.close()


def connect(**kw):
    return HttpCh(**kw)


def _statements(sql):
    return [s.strip() for s in sql.split(";\n") if s.strip().rstrip(";")]


def migrate(ch, directory=None) -> list:
    """Apply ch_migrations/*.sql in order. Returns versions applied now.
    An already-applied migration that was edited since is an error."""
    files = sorted(pathlib.Path(directory or MIGRATIONS_DIR).glob("*.sql"))
    ch.command("CREATE TABLE IF NOT EXISTS schema_migrations (version String, checksum String, "
               "applied_at DateTime DEFAULT now()) ENGINE = MergeTree ORDER BY version")
    done = {v: c for v, c in ch.rows("SELECT version, checksum FROM schema_migrations")}
    applied = []
    for f in files:
        sql = f.read_text()
        ck = hashlib.sha256(sql.encode()).hexdigest()
        if f.stem in done:
            if done[f.stem] != ck:
                raise RuntimeError("clickhouse migration %s was changed after it was applied" % f.stem)
            continue
        for st in _statements(sql):
            ch.command(st)
        ch.command("INSERT INTO schema_migrations (version, checksum) VALUES ('%s', '%s')" % (f.stem, ck))
        applied.append(f.stem)
    return applied


def count_events(ch, kind=None) -> int:
    q = "SELECT count() FROM ghost_events" + (" WHERE kind = '%s'" % kind if kind else "")
    return int(ch.rows(q)[0][0])


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "migrate":
        a = migrate(connect())
        print("applied:", ", ".join(a) if a else "nothing (up to date)")
    else:
        sys.exit("usage: events_ch.py migrate")
