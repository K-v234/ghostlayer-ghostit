"""WI-CA-02: python3 test_prov_store.py (from causal-engine/). Needs duckdb."""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PROVENANCE_DB_PATH", os.path.join(tempfile.mkdtemp(), "p.db"))
import store as S


class T(unittest.TestCase):
    def setUp(self):
        self.p = os.path.join(tempfile.mkdtemp(), "p.db")
        self.s = S.ProvenanceStore(self.p)

    def test_replaying_the_same_event_makes_no_second_edge(self):
        for _ in range(3):
            self.s.save_node("proc:a:m:b:1:0", "process", {}, 1.0, scope="a:m:b", source_event_id="e1")
            self.s.save_edge("proc:a:m:b:1:0", "file:x", "write", 1.0, scope="a:m:b", source_event_id="e1")
        self.assertEqual(self.s.stats(), {"nodes": 1, "edges": 1})
        eid = self.s.conn.execute("SELECT edge_id FROM prov_edges").fetchone()[0]
        self.assertEqual(self.s.events_behind(eid), "e1")          # the edge can be traced back to the event that made it

    def test_erase_tenant_removes_only_that_tenant_and_leaves_unscoped_rows_visible(self):
        self.s.save_node("n1", "process", {}, 1.0, scope="a:m:b")
        self.s.save_node("n2", "process", {}, 1.0, scope="ab:m:b")      # tenant 'ab' must not match tenant 'a'
        self.s.save_node("n3", "process", {}, 1.0)                       # legacy, no scope
        self.s.save_edge("n1", "n2", "x", 1.0, scope="a:m:b")
        r = self.s.erase_tenant("a")
        self.assertEqual(r, {"nodes": 1, "edges": 1})
        self.assertEqual(self.s.stats()["nodes"], 2)
        self.assertEqual(self.s.unscoped_counts()["nodes"], 1)

    def test_checkpoint_survives_reopen_and_ttl_removes_old_rows(self):
        self.s.set_checkpoint("pipeline_offset", 42)
        self.s.conn.close()
        s2 = S.ProvenanceStore(self.p)
        self.assertEqual(s2.get_checkpoint("pipeline_offset"), 42)
        self.assertEqual(s2.get_checkpoint("unknown"), 0)
        s2.save_node("old", "process", {}, 1.0)
        s2.cleanup_old(days=30)
        self.assertEqual(s2.stats()["nodes"], 0)

    def test_an_old_database_without_the_new_columns_is_upgraded(self):
        import duckdb
        p = os.path.join(tempfile.mkdtemp(), "old.db")
        c = duckdb.connect(p)
        c.execute("CREATE TABLE prov_nodes (node_id VARCHAR NOT NULL, ntype VARCHAR NOT NULL, attrs VARCHAR, ts DOUBLE, PRIMARY KEY (node_id))")
        c.execute("CREATE TABLE prov_edges (edge_id VARCHAR NOT NULL, src_id VARCHAR NOT NULL, dst_id VARCHAR NOT NULL, etype VARCHAR NOT NULL, ts DOUBLE, attrs VARCHAR, PRIMARY KEY (edge_id))")
        c.execute("CREATE INDEX idx_prov_src ON prov_edges(src_id)"); c.execute("CREATE INDEX idx_prov_ts ON prov_nodes(ts)")
        c.execute("INSERT INTO prov_nodes VALUES ('legacy','process','{}',1.0)")
        c.close()
        s = S.ProvenanceStore(p)
        self.assertEqual(s.unscoped_counts()["nodes"], 1)
        s.save_node("new", "process", {}, 2.0, scope="a:m:b")
        self.assertEqual(s.stats()["nodes"], 2)


if __name__ == "__main__":
    unittest.main()
