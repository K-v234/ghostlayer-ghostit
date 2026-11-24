"""Erasing one customer from the Parquet archive (blueprint 06 / DPDP erasure).

Only the files that hold the customer's rows are rewritten; every other file is left untouched.
  * Files written since customer tagging have a customer_id column. A footer-statistics check skips files that cannot hold
    the customer, then the matching rows are dropped.
  * Older files have no such column. Their rows are matched through ClickHouse, which does carry customer_id: a row is the
    customer's only if ClickHouse holds the same (id, received_at) under that customer and the same kind. A file that is not yet
    shipped to ClickHouse cannot be attributed this way and is reported (the erasure then fails and can simply be run again).
A rewritten file replaces the old one atomically; a file left without rows is removed and marked deleted in the catalogue.
Run it BEFORE the ClickHouse delete (the legacy matching needs ClickHouse's customer tags). Safe to repeat.
CLI (inside a service that has /data, PostgreSQL and ClickHouse): python3 parquet_erase.py plan|erase <customer_id> [max_files]
"""
import os
import sys

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

MIN_EPOCH = 1_000_000_000


def _lit(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _inside(root, rel):
    full = os.path.realpath(os.path.join(root, rel))
    if not full.startswith(os.path.realpath(root) + os.sep):
        raise ValueError("catalogue path escapes the archive root: %r" % rel)
    return full


def _may_hold(pf, idx, cid):
    md = pf.metadata
    for g in range(md.num_row_groups):
        st = md.row_group(g).column(idx).statistics
        if st is None or not st.has_min_max or st.min <= cid <= st.max:
            return True
    return False


def _clickhouse_pairs(ch, cid, kind, ids, recv, part_epoch):
    """The (id, effective received_at) pairs of this file that ClickHouse holds for the customer."""
    lo_id, hi_id = min(ids), max(ids)
    eff = [r if r >= MIN_EPOCH else part_epoch for r in recv]
    lo_t, hi_t = min(eff), max(eff)
    sql = ("SELECT arrayStringConcat(groupArray(concat(toString(id), ':', toString(received_at))), ',') FROM ghost_events WHERE customer_id = "
           + _lit(cid) + " AND kind = " + _lit(kind) + " AND received_dt BETWEEN toDateTime(%d) AND toDateTime(%d) AND id BETWEEN %d AND %d"
           % (lo_t, hi_t, lo_id, hi_id))
    out = ch.scalar(sql).strip()
    pairs = set()
    if out:
        for tok in out.split(","):
            a, _, b = tok.partition(":")
            pairs.add((int(a), int(b)))
    return pairs


def _meta(table):
    def mm(name):
        if name not in table.column_names or table.num_rows == 0:
            return None, None
        r = pc.min_max(table[name]).as_py()
        return r["min"], r["max"]
    lo_i, hi_i = mm("id")
    lo_r, hi_r = mm("received_at")
    return lo_i, hi_i, lo_r, hi_r


def erase_customer(root, conn, ch, customer_id, dry_run=False, max_files=None):
    if not isinstance(customer_id, str) or not customer_id:
        raise ValueError("customer id is required")
    rows = conn.execute("SELECT path, kind, partition_hour, state FROM event_files WHERE state <> 'deleted' ORDER BY partition_hour, path").fetchall()
    res = {"status": "done", "dry_run": bool(dry_run), "files_checked": 0, "files_with_customer": 0, "files_rewritten": 0, "files_deleted": 0,
           "rows_removed": 0, "legacy_files_checked": 0, "problems": []}
    for row in rows:
        if max_files is not None and res["files_checked"] >= max_files:
            break
        rel, kind, state = row["path"], row["kind"], row["state"]
        res["files_checked"] += 1
        try:
            full = _inside(root, rel)
            if not os.path.exists(full):
                continue
            pf = pq.ParquetFile(full)
            names = pf.schema_arrow.names
            if "customer_id" in names:
                if not _may_hold(pf, names.index("customer_id"), customer_id):
                    continue
                table = pf.read()
                mask = pc.equal(pc.fill_null(table["customer_id"], ""), customer_id)
            else:
                res["legacy_files_checked"] += 1
                if "id" not in names or "received_at" not in names or pf.metadata.num_rows == 0:
                    continue
                table = pf.read()
                if ch is None:
                    res["problems"].append("%s: file has no customer column and ClickHouse is not configured" % rel)
                    continue
                part_epoch = int(row["partition_hour"].timestamp())
                ids = table["id"].to_pylist()
                recv = [int(x or 0) for x in table["received_at"].to_pylist()]
                pairs = _clickhouse_pairs(ch, customer_id, kind, [int(x or 0) for x in ids], recv, part_epoch)
                if state != "shipped":
                    res["problems"].append("%s: not shipped to ClickHouse yet, so its rows cannot be attributed (run again after it ships)" % rel)
                    continue
                if not pairs:
                    continue
                keep_flags = [((int(i or 0), r if r >= MIN_EPOCH else part_epoch) in pairs) for i, r in zip(ids, recv)]
                mask = pa.array(keep_flags, type=pa.bool_())
            n = int(pc.sum(pc.cast(mask, pa.int64())).as_py() or 0)
            if n == 0:
                continue
            res["files_with_customer"] += 1
            res["rows_removed"] += n
            if dry_run:
                continue
            kept = table.filter(pc.invert(mask))
            if kept.num_rows == 0:
                os.unlink(full)
                conn.execute("UPDATE event_files SET state = 'deleted', rows = 0 WHERE path = %s", (rel,))
                res["files_deleted"] += 1
            else:
                tmp = full + ".erase.tmp"
                pq.write_table(kept, tmp, compression="snappy", row_group_size=10_000)
                os.replace(tmp, full)
                lo_i, hi_i, lo_r, hi_r = _meta(kept)
                conn.execute("UPDATE event_files SET rows = %s, bytes = %s, min_id = %s, max_id = %s, min_received = %s, max_received = %s WHERE path = %s",
                             (kept.num_rows, os.path.getsize(full), lo_i, hi_i, lo_r, hi_r, rel))
                res["files_rewritten"] += 1
        except Exception as ex:
            res["problems"].append("%s: %s" % (rel, str(ex)[:200]))
    if res["problems"]:
        res["status"] = "failed"
        res["reason"] = "%d file(s) could not be processed; first: %s" % (len(res["problems"]), res["problems"][0])
        res["problems"] = res["problems"][:20]
    return res


def main(argv):
    if len(argv) < 3 or argv[1] not in ("plan", "erase"):
        print(__doc__)
        return 2
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    import ghostit_db
    from compliance.erasure_api import _Ch
    root = os.environ.get("GHOST_PARQUET_ROOT", "/data/parquet")
    with ghostit_db.connect() as conn:
        res = erase_customer(root, conn, _Ch.from_env(), argv[2], dry_run=(argv[1] == "plan"), max_files=int(argv[3]) if len(argv) > 3 else None)
    import json
    print(json.dumps(res, indent=1, default=str))
    return 0 if res["status"] == "done" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
