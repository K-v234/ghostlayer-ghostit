"""Needs a scratch PostgreSQL (GHOST_TEST_DSN; the event_files table is recreated in it). Skipped otherwise."""
import os, re, sys, tempfile, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
dsn = os.environ.get("GHOST_TEST_DSN")
if not dsn:
    print("SKIPPED: GHOST_TEST_DSN not set"); sys.exit(0)
from datetime import datetime, timezone
import psycopg
from psycopg.rows import dict_row
import pyarrow as pa
import pyarrow.parquet as pq
import parquet_erase as PE

ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1

c = psycopg.connect(dsn, row_factory=dict_row, autocommit=True)
c.execute("DROP TABLE IF EXISTS event_files")
c.execute("""CREATE TABLE event_files (path text PRIMARY KEY, kind text NOT NULL, partition_hour timestamptz NOT NULL, rows bigint NOT NULL,
  min_id bigint, max_id bigint, min_received bigint, max_received bigint, bytes bigint NOT NULL, state text NOT NULL DEFAULT 'pending',
  CONSTRAINT k CHECK (kind IN ('raw','alert')), CONSTRAINT s CHECK (state IN ('pending','shipped','failed','deleted')))""")

root = tempfile.mkdtemp()
HOUR = datetime(2026, 11, 24, 7, tzinfo=timezone.utc); EP = int(HOUR.timestamp())

def make(rel, rows, kind="raw", state="shipped", column=True):
    """rows: [(id, received_at, customer)]"""
    cols = {"id": [r[0] for r in rows], "received_at": [r[1] for r in rows], "comm": ["c%d" % r[0] for r in rows]}
    if column: cols["customer_id"] = [r[2] for r in rows]
    full = os.path.join(root, rel); os.makedirs(os.path.dirname(full), exist_ok=True)
    pq.write_table(pa.table(cols), full, row_group_size=2)
    c.execute("INSERT INTO event_files VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
              (rel, kind, HOUR, len(rows), min(r[0] for r in rows), max(r[0] for r in rows), min(r[1] for r in rows), max(r[1] for r in rows), os.path.getsize(full), state))
    return full

def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()

class FakeCh:
    """ClickHouse holding (id, received_at, customer, kind); answers the one query the eraser sends."""
    def __init__(self, rows): self.rows, self.queries = rows, []
    def scalar(self, sql):
        self.queries.append(sql)
        cust = re.search(r"customer_id = '([^']*)'", sql).group(1); kind = re.search(r"kind = '([^']*)'", sql).group(1)
        lo, hi = map(int, re.search(r"id BETWEEN (\d+) AND (\d+)", sql).groups())
        t0, t1 = map(int, re.findall(r"toDateTime\((\d+)\)", sql))
        return ",".join("%d:%d" % (i, r) for i, r, cu, k in self.rows if cu == cust and k == kind and lo <= i <= hi and t0 <= r <= t1)

def rd(rel): return pq.read_table(os.path.join(root, rel))

# ---- files with a customer column
mixed = make("2026/11/24/07/mixed.parquet", [(1, EP + 1, "acme"), (2, EP + 2, "beta"), (3, EP + 3, "acme"), (4, EP + 4, "")])
only = make("2026/11/24/07/only.parquet", [(10, EP + 10, "acme"), (11, EP + 11, "acme")])
other = make("2026/11/24/07/other.parquet", [(20, EP + 20, "beta"), (21, EP + 21, "zeta")])
h_other = sha(other)
r = PE.erase_customer(root, c, None, "acme", dry_run=True)
check(r["status"] == "done" and r["rows_removed"] == 4 and r["files_with_customer"] == 2, "dry run counts the rows: %r" % r)
check(sha(other) == h_other and rd("2026/11/24/07/mixed.parquet").num_rows == 4 and os.path.exists(only), "dry run changes nothing")
r = PE.erase_customer(root, c, None, "acme")
check(r["status"] == "done" and r["rows_removed"] == 4 and r["files_rewritten"] == 1 and r["files_deleted"] == 1, "erase result: %r" % r)
t = rd("2026/11/24/07/mixed.parquet")
check(t.column("customer_id").to_pylist() == ["beta", ""] and t.column("id").to_pylist() == [2, 4] and t.column("comm").to_pylist() == ["c2", "c4"], "other customers' rows kept intact, all columns")
check(not os.path.exists(only), "a file left empty is removed")
check(sha(other) == h_other, "a file without the customer is byte-for-byte untouched")
row = c.execute("SELECT * FROM event_files WHERE path = '2026/11/24/07/mixed.parquet'").fetchone()
check(row["rows"] == 2 and row["min_id"] == 2 and row["max_id"] == 4 and row["bytes"] == os.path.getsize(mixed), "catalogue row updated")
check(c.execute("SELECT state, rows FROM event_files WHERE path = '2026/11/24/07/only.parquet'").fetchone() == {"state": "deleted", "rows": 0}, "removed file marked deleted")
r = PE.erase_customer(root, c, None, "acme")
check(r["rows_removed"] == 0 and r["files_rewritten"] == 0, "running it again is harmless")
check(not [f for _, _, fs in os.walk(root) for f in fs if f.endswith(".tmp")], "no temp files left")
check(PE.erase_customer(root, c, None, "nobody")["rows_removed"] == 0, "unknown customer: nothing happens")
for bad in ("", None):
    try: PE.erase_customer(root, c, None, bad); check(False, "empty customer refused")
    except ValueError: check(True, "empty customer refused")

# ---- footer statistics let the eraser skip files without reading them
reads = []
orig = pq.ParquetFile.read
pq.ParquetFile.read = lambda self, *a, **k: (reads.append(1), orig(self, *a, **k))[1]
try:
    PE.erase_customer(root, c, None, "zzz-sorts-after-everything")
    check(not reads, "files whose customer range excludes the customer are not read")
finally:
    pq.ParquetFile.read = orig

# ---- legacy files (no customer column), matched through ClickHouse by (id, received_at, kind)
leg = make("2026/11/24/08/legacy.parquet", [(100, EP + 100, ""), (101, EP + 101, ""), (102, EP + 102, ""), (103, EP + 103, "")], column=False)
ch = FakeCh([(100, EP + 100, "acme", "raw"), (101, EP + 101, "beta", "raw"), (102, EP + 101, "acme", "raw"),   # 102: same id, other received_at -> not this row
             (103, EP + 103, "acme", "alert")])                                                              # 103: same id, other kind -> not this row
r = PE.erase_customer(root, c, ch, "acme")
check(r["status"] == "done" and r["rows_removed"] == 1 and r["files_rewritten"] == 1 and r["legacy_files_checked"] >= 1, "legacy erase: %r" % r)
check(rd("2026/11/24/08/legacy.parquet").column("id").to_pylist() == [101, 102, 103], "only the exact (id, received_at, kind) match was removed")
check(all("kind = 'raw'" in q for q in ch.queries if "id BETWEEN 100" in q), "ClickHouse is asked for the file's own kind")
# an unshipped legacy file cannot be attributed
make("2026/11/24/09/pending.parquet", [(200, EP + 200, "")], state="pending", column=False)
before = sha(os.path.join(root, "2026/11/24/09/pending.parquet"))
r = PE.erase_customer(root, c, FakeCh([(200, EP + 200, "acme", "raw")]), "acme")
check(r["status"] == "failed" and "not shipped" in r["reason"] and sha(os.path.join(root, "2026/11/24/09/pending.parquet")) == before, "unshipped legacy file: reported, untouched")
# ClickHouse not configured: legacy files cannot be attributed
r = PE.erase_customer(root, c, None, "acme")
check(r["status"] == "failed" and "ClickHouse is not configured" in r["reason"], "no ClickHouse: legacy files reported")
# a damaged file does not stop the others, and is reported
bad = make("2026/11/24/10/bad.parquet", [(300, EP + 300, "acme")])
open(bad, "wb").write(b"not parquet")
good = make("2026/11/24/10/good.parquet", [(301, EP + 301, "acme"), (302, EP + 302, "beta")])
r = PE.erase_customer(root, c, FakeCh([]), "acme")
check(r["status"] == "failed" and rd("2026/11/24/10/good.parquet").column("id").to_pylist() == [302], "damaged file reported, the rest still erased")
# catalogue path traversal is refused
c.execute("INSERT INTO event_files VALUES ('../../etc/passwd','raw',%s,1,1,1,1,1,1,'shipped')", (HOUR,))
r = PE.erase_customer(root, c, FakeCh([]), "acme")
check(any("escapes" in p for p in r["problems"]), "path outside the archive root refused")
check(os.path.exists("/etc/passwd"), "nothing outside the root touched")
c.execute("DROP TABLE IF EXISTS event_files")      # leave the scratch database as found (other tests run migrations on it)
print("ALL %d CHECKS OK" % ok)
