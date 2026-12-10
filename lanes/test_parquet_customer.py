"""Parquet files written by the archive writers carry customer_id and machine_id (needed to erase a customer from the archive)."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyarrow.parquet as pq
import archive_writer as A

ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1

d = tempfile.mkdtemp()
p = os.path.join(d, "2026", "11", "24", "07", "b.parquet")
ev = [dict(id=1, ts=2, received_at=1795500000, comm="bash", type="open", customer_id="acme", machine_id="m1"),
      dict(id=2, ts=3, received_at=1795500001, comm="curl", type="connect", customer_id="beta", machine_id="m2"),
      dict(id=3, ts=4, received_at=1795500002, comm="x", type="exec"),
      dict(id=4, ts=5, received_at=1795500003, comm="y", type="exec", customer_id=None, machine_id=None)]
A.write_parquet(ev, p)
t = pq.read_table(p)
check(t.column_names[:21] == ["id", "ts", "received_at", "pid", "ppid", "uid", "gid", "comm", "type", "score", "alert", "reasons", "file", "args",
                              "flags", "daddr", "dport", "family", "clone_flags", "dpdp_pii_flag", "integrity"], "the first 21 columns are unchanged and in order")
check(t.column_names[21:23] == ["customer_id", "machine_id"], "customer_id and machine_id follow the first 21 columns (identity columns are appended after them)")
check(t.column("customer_id").to_pylist() == ["acme", "beta", "", ""], "customer ids stored; missing ones are empty, never null")
check(t.column("machine_id").to_pylist() == ["m1", "m2", "", ""], "machine ids stored")
check(str(t.schema.field("customer_id").type) == "string", "string type")
f = pq.ParquetFile(p); i = f.schema_arrow.names.index("customer_id")
st = f.metadata.row_group(0).column(i).statistics
check(st is not None and st.has_min_max and st.min == "" and st.max == "beta", "footer statistics let an eraser skip files without reading data")
check(sorted(t.column("id").to_pylist()) == [1, 2, 3, 4], "no row lost")
check(not os.path.exists(p + ".tmp"), "no temp file left")
# an old-style reader that selects only the old columns still works
old = pq.read_table(p, columns=["id", "comm", "integrity"])
check(old.num_rows == 4, "old column selections still work")
print("ALL %d CHECKS OK" % ok)
