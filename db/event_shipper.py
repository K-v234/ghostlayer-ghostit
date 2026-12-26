"""Ships Parquet event files into ClickHouse and keeps the partition catalogue (PostgreSQL) current.

  python event_shipper.py backfill --root /data/parquet     register every file, ship everything not shipped
  python event_shipper.py once     --root /data/parquet     register files of the last 3 hours, ship what is pending
  python event_shipper.py loop     --root /data/parquet     `once` every 30 s
  python event_shipper.py verify                            catalogue vs ClickHouse row counts
  add --dry-run to backfill/once to only report

Re-shipping a file is safe: every insert block carries a deduplication token made from the file path.
"""
import argparse
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import event_catalogue as cat
import events_ch
import ghostit_db

BATCH_ROWS = 20_000
_U32 = 0xFFFFFFFF
_U64 = 0x7FFFFFFFFFFFFFFF


# ---------------------------------------------------------------- discovery (no recursive glob)
def _dirs(path):
    try:
        return sorted(e.name for e in os.scandir(path) if e.is_dir() and e.name.isdigit())
    except FileNotFoundError:
        return []


def discover(root, since=None):
    """Yield (relative path, kind, partition_hour) for finished Parquet files under root, oldest first.
    Layout: [alerts/]YYYY/MM/DD/HH/batch_*.parquet. With `since` (aware datetime) older hours are skipped."""
    for base, kind in ((root, "raw"), (os.path.join(root, "alerts"), "alert")):
        for y in _dirs(base):
            for m in _dirs(os.path.join(base, y)):
                for d in _dirs(os.path.join(base, y, m)):
                    for h in _dirs(os.path.join(base, y, m, d)):
                        try:
                            hour = datetime(int(y), int(m), int(d), int(h), tzinfo=timezone.utc)
                        except ValueError:
                            continue
                        if since is not None and hour < since:
                            continue
                        hd = os.path.join(base, y, m, d, h)
                        for e in sorted(os.scandir(hd), key=lambda e: e.name):
                            if e.is_file() and e.name.endswith(".parquet"):
                                yield os.path.relpath(e.path, root), kind, hour


def file_meta(abs_path):
    """Row count and id / received_at ranges from the Parquet footer (no data is read)."""
    import pyarrow.parquet as pq
    md = pq.ParquetFile(abs_path).metadata
    out = {"rows": md.num_rows, "bytes": os.path.getsize(abs_path),
           "min_id": None, "max_id": None, "min_received": None, "max_received": None}
    names = [md.schema.column(i).name for i in range(md.num_columns)]
    for col, lo, hi in (("id", "min_id", "max_id"), ("received_at", "min_received", "max_received")):
        if col not in names or md.num_row_groups == 0:
            continue
        i = names.index(col)
        mins, maxs = [], []
        for g in range(md.num_row_groups):
            st = md.row_group(g).column(i).statistics
            if st is None or not st.has_min_max:
                mins = maxs = []
                break
            mins.append(st.min)
            maxs.append(st.max)
        if mins:
            out[lo], out[hi] = int(min(mins)), int(max(maxs))
    return out


def register_new(root, since=None, dry_run=False) -> int:
    """Add files the catalogue does not know yet. Returns how many."""
    with ghostit_db.connect() as con:
        known = cat.known_paths(con, since)
    new = [t for t in discover(root, since) if t[0] not in known]
    if dry_run:
        return len(new)
    n = 0
    with ghostit_db.connect() as con:
        for rel, kind, hour in new:
            try:
                meta = file_meta(os.path.join(root, rel))
            except Exception as ex:                       # unreadable file: leave it, report it, keep going
                print("skip unreadable %s: %s" % (rel, ex), file=sys.stderr)
                continue
            if cat.register_file(con, dict(path=rel, kind=kind, partition_hour=hour, **meta)):
                n += 1
    return n


# ---------------------------------------------------------------- shipping
def _columns(tbl, kind, partition_epoch, extras=None):
    """One list per ClickHouse column, built with vectorised pyarrow (no per-row Python)."""
    import pyarrow as pa
    import pyarrow.compute as pc
    n = tbl.num_rows
    have = set(tbl.column_names)

    def ints(name, hi):
        if name not in have:
            return [0] * n
        a = pc.fill_null(tbl[name].cast(pa.int64()), 0)
        return pc.min_element_wise(pc.max_element_wise(a, 0), hi).to_pylist()

    def sints(name):
        if name not in have:
            return [0] * n
        a = pc.fill_null(tbl[name].cast(pa.int64()), 0)
        return pc.min_element_wise(pc.max_element_wise(a, -2147483648), 2147483647).to_pylist()

    def strs(name):
        if name not in have:
            return [""] * n
        return pc.fill_null(tbl[name].cast(pa.string()), "").to_pylist()

    def bools(name):
        if name not in have:
            return [False] * n
        return pc.fill_null(tbl[name].cast(pa.bool_()), False).to_pylist()

    def x(name, default):                                 # host / agent / customer_id / machine_id: the caller's values, else the file's own columns
        v = (extras or {}).get(name)
        if v is not None:
            return [default if i is None else str(i) for i in v]
        if name in have:                                  # a file shipped later by the retry loop has no caller values, but it carries the columns
            return [c or default for c in strs(name)]
        return [default] * n

    received = ints("received_at", _U64)
    received = [r if r >= 1_000_000_000 else partition_epoch for r in received]   # 0 would be TTL-deleted at once
    return [
        ints("id", _U64), ints("ts", _U64), received,
        ints("pid", _U32), ints("ppid", _U32), ints("uid", _U32), ints("gid", _U32),
        strs("comm"), strs("type"), ints("score", 65535), bools("alert"),
        strs("reasons"), strs("file"), strs("args"), sints("flags"), strs("daddr"),
        ints("dport", 65535), ints("family", 65535), ints("clone_flags", _U64),
        bools("dpdp_pii_flag"), sints("integrity"),
        [kind] * n, x("host", "linux"), x("agent", ""), x("customer_id", ""), x("machine_id", ""),
        [max(v, 1) for v in ints("coalesced", _U32)],      # occurrences a coalesced record stands for; old files default to 1
        strs("event_uuid"), strs("boot_id"), ints("monotonic_sequence", _U64), ints("proc_start_ns", _U64), ints("parent_start_ns", _U64),
    ]


def ship_file(ch, root, rel, kind, hour, expect_rows=None, extras=None) -> int:
    """Insert one Parquet file into ghost_events. Returns rows inserted. Idempotent (dedup tokens)."""
    import pyarrow as pa
    import pyarrow.parquet as pq
    pf = pq.ParquetFile(os.path.join(root, rel))
    epoch = int(hour.timestamp())
    if extras is not None and any(len(v) != pf.metadata.num_rows for v in extras.values()):
        raise RuntimeError("host/agent/customer values do not line up with the rows of " + rel)
    total = 0
    for i, batch in enumerate(pf.iter_batches(batch_size=BATCH_ROWS)):
        ex = {k: v[total:total + batch.num_rows] for k, v in extras.items()} if extras is not None else None
        cols = _columns(pa.Table.from_batches([batch]), kind, epoch, ex)
        ch.insert("ghost_events", events_ch.EVENT_COLUMNS_V3, cols,
                  {"insert_deduplication_token": "%s#%d" % (rel, i)})
        total += batch.num_rows
    if expect_rows is not None and total != expect_rows:
        raise RuntimeError("shipped %d rows but the catalogue expects %d" % (total, expect_rows))
    return total


def ship_pending(ch, root, limit=50, max_seconds=None) -> dict:
    t0 = time.monotonic()
    shipped = failed = rows = 0
    failed_now = set()                    # a file that failed is retried on the next run, not in a hot loop
    while True:
        if max_seconds is not None and time.monotonic() - t0 > max_seconds:
            break
        with ghostit_db.connect() as con:
            todo = [f for f in cat.todo(con, limit + len(failed_now)) if f["path"] not in failed_now]
        if not todo:
            break
        progressed = False
        for f in todo:
            if max_seconds is not None and time.monotonic() - t0 > max_seconds:
                break
            try:
                n = ship_file(ch, root, f["path"], f["kind"], f["partition_hour"], f["rows"])
                with ghostit_db.connect() as con:
                    cat.mark_shipped(con, f["path"])
                shipped += 1
                rows += n
                progressed = True
            except Exception as ex:
                with ghostit_db.connect() as con:
                    cat.mark_failed(con, f["path"], ex)
                failed += 1
                failed_now.add(f["path"])
                print("ship failed %s: %s" % (f["path"], ex), file=sys.stderr)
        if not progressed:
            break
    return {"shipped_files": shipped, "rows": rows, "failed_files": failed}


def parse_rel(rel):
    """(kind, partition hour) from a catalogue path: [alerts/]YYYY/MM/DD/HH/file.parquet"""
    parts = rel.replace(os.sep, "/").split("/")
    kind = "alert" if parts[0] == "alerts" else "raw"
    p = parts[1:] if kind == "alert" else parts
    if len(p) != 5:
        raise ValueError("not a catalogue path: " + rel)
    return kind, datetime(int(p[0]), int(p[1]), int(p[2]), int(p[3]), tzinfo=timezone.utc)


def ingest_file(ch, root, rel, kind, hour, extras=None) -> int:
    """Register one freshly written Parquet file and ship it now. On failure it stays 'failed' for the loop."""
    meta = file_meta(os.path.join(root, rel))
    with ghostit_db.connect() as con:
        cat.register_file(con, dict(path=rel, kind=kind, partition_hour=hour, **meta))
    try:
        n = ship_file(ch, root, rel, kind, hour, meta["rows"], extras)
    except Exception as ex:
        with ghostit_db.connect() as con:
            cat.mark_failed(con, rel, ex)
        raise
    with ghostit_db.connect() as con:
        cat.mark_shipped(con, rel)
    return n


def verify(ch) -> dict:
    with ghostit_db.connect() as con:
        cat_rows = cat.shipped_rows(con)
        tot = cat.totals(con)
    ch_rows = events_ch.count_events(ch)
    return {"catalogue": [dict(r) for r in tot], "catalogue_shipped_rows": cat_rows,
            "clickhouse_rows": ch_rows, "match": cat_rows == ch_rows}


def run_once(ch, root, since_hours=3, max_seconds=None) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=since_hours) if since_hours else None
    added = register_new(root, since)
    out = ship_pending(ch, root, max_seconds=max_seconds)
    out["registered"] = added
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["backfill", "once", "loop", "verify", "dead", "replay"])
    ap.add_argument("--path", help="replay: one catalogue path; without it, every file that used all its attempts")
    ap.add_argument("--root", default=os.environ.get("GHOST_PARQUET_DIR", "/data/parquet"))
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    ghostit_db.migrate()
    if a.dry_run:
        since = None if a.cmd == "backfill" else datetime.now(timezone.utc) - timedelta(hours=3)
        print("dry run: %d unregistered files under %s" % (register_new(a.root, since, dry_run=True), a.root))
        return 0
    if a.cmd in ("dead", "replay"):
        with ghostit_db.connect() as con:
            if a.cmd == "dead":
                rows = cat.dead(con)
                for r in rows:
                    print("%s attempts=%s %s" % (r["path"], r["attempts"], (r["last_error"] or "")[:120]))
                print("%d files gave up" % len(rows))
            else:
                n = (cat.requeue(con, a.path) or 1) if a.path else cat.requeue_dead(con)
                print("requeued %s file(s); they ship again on the next run with the same dedup tokens (no duplicate rows)" % n)
        return 0
    ch = events_ch.connect()
    events_ch.migrate(ch)
    if a.cmd == "verify":
        v = verify(ch)
        for r in v["catalogue"]:
            print("  %-5s %-8s files=%-5s rows=%-10s bytes=%s" % (r["kind"], r["state"], r["files"], r["rows"], r["bytes"]))
        print("catalogue shipped rows: %d | clickhouse rows: %d | %s" % (
            v["catalogue_shipped_rows"], v["clickhouse_rows"], "MATCH" if v["match"] else "MISMATCH"))
        return 0 if v["match"] else 1
    if a.cmd == "backfill":
        print("registered new files:", register_new(a.root, None))
        t0 = time.time()
        out = ship_pending(ch, a.root)
        out["seconds"] = round(time.time() - t0, 1)
        print(out)
        return 1 if out["failed_files"] else 0
    if a.cmd == "once":
        print(run_once(ch, a.root))
        return 0
    while True:                                           # loop
        try:
            r = run_once(ch, a.root)
            if r["registered"] or r["shipped_files"] or r["failed_files"]:
                print(r, flush=True)
        except Exception as ex:
            print("shipper cycle failed: %s" % ex, file=sys.stderr, flush=True)
        time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())
