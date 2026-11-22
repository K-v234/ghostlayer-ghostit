"""Read queries on ClickHouse ghost_events (replaces the DuckDB-over-Parquet scans)."""
import time

HISTORY_COLUMNS = ["id", "ts", "received_at", "pid", "ppid", "uid", "gid", "comm", "type", "score", "alert",
                   "reasons", "file", "args", "flags", "daddr", "dport", "family", "clone_flags",
                   "dpdp_pii_flag", "integrity", "host", "agent", "customer_id", "machine_id"]


def lit(v) -> str:
    """ClickHouse string literal."""
    return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'").replace("\x00", "") + "'"


def history(ch, file_pattern=None, comm_pattern=None, event_type=None, customer_id=None,
            min_score=0, days_back=7, limit=200, now=None) -> list:
    """Newest-first events; same filters /events/history has always had. Returns a list of dicts."""
    cutoff = int((now if now is not None else time.time()) - int(days_back) * 86400)
    where = ["received_dt >= toDateTime(%d, 'UTC')" % cutoff]
    if min_score:
        where.append("score >= %d" % int(min_score))
    if event_type:
        where.append("type = " + lit(event_type))
    if customer_id:
        where.append("customer_id = " + lit(customer_id))
    if comm_pattern:
        where.append("comm ILIKE " + lit("%" + comm_pattern + "%"))
    if file_pattern:
        where.append("file ILIKE " + lit("%" + file_pattern + "%"))
    sql = ("SELECT " + ", ".join(HISTORY_COLUMNS) + " FROM ghost_events WHERE " + " AND ".join(where) +
           " ORDER BY ts DESC LIMIT %d" % max(1, min(int(limit), 5000)))
    return [dict(zip(HISTORY_COLUMNS, r)) for r in ch.rows(sql)]


def max_id(ch):
    v = ch.rows("SELECT max(id) FROM ghost_events")[0][0]
    return int(v) if v else None
