import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from chdb import session
import ghostgraph as G

DDL = """CREATE TABLE {db}.ghost_events (id UInt64, ts UInt64, received_at UInt64, pid UInt32, ppid UInt32, uid UInt32, gid UInt32, comm LowCardinality(String), type LowCardinality(String),
 score UInt16, alert Bool, reasons String, file String, args String, flags Int32, daddr String, dport UInt16, family UInt16, clone_flags UInt64, dpdp_pii_flag Bool, integrity Int32,
 kind LowCardinality(String) DEFAULT 'raw', host LowCardinality(String) DEFAULT 'linux', agent LowCardinality(String) DEFAULT '', customer_id LowCardinality(String) DEFAULT '', machine_id String DEFAULT '')
 ENGINE = MergeTree ORDER BY (customer_id, received_at, id)"""


_SEQ = [0]


class Local:
    def __init__(self):
        _SEQ[0] += 1; self.db = "g%d" % _SEQ[0]          # chdb shares one engine per process: one database per instance
        self.s = session.Session(); self.s.query("CREATE DATABASE %s" % self.db); self.s.query(DDL.format(db=self.db)); self.n = 0
    def add(self, pid, ppid, comm, typ="exec", t=1000, cust="acme", mach="m1", score=0, alert=False, reasons="", file="", daddr="", dport=0, kind="raw"):
        self.n += 1
        q = lambda x: "'" + str(x).replace("'", "\\'") + "'"
        self.s.query("INSERT INTO %s.ghost_events (id, ts, received_at, pid, ppid, comm, type, score, alert, reasons, file, daddr, dport, kind, customer_id, machine_id) VALUES "
                     "(%d,0,%d,%d,%d,%s,%s,%d,%d,%s,%s,%s,%d,%s,%s,%s)" % (self.db, self.n, t, pid, ppid, q(comm), q(typ), score, alert, q(reasons), q(file), q(daddr), dport, q(kind), q(cust), q(mach)))
        return self.n
    def rows(self, sql, params=None):
        import json
        out = str(self.s.query(sql.replace("ghost_events", self.db + ".ghost_events") + " FORMAT JSONEachRow", params=params or {}))
        return [json.loads(x) for x in out.splitlines() if x.strip()]


class Graph(unittest.TestCase):
    def setUp(self):
        self.c = Local()

    def scenario(self):
        c = self.c
        c.add(1, 0, "systemd"); c.add(100, 1, "sshd", t=990); c.add(200, 100, "bash", t=995)
        c.add(300, 200, "curl", daddr="203.0.113.9", dport=443); c.add(300, 200, "curl", daddr="203.0.113.9", dport=443, t=1001)
        c.add(300, 200, "curl", typ="file_write", file="/tmp/payload")
        a = c.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, reasons="C2 beacon pattern", t=1002)
        c.add(400, 300, "sh", t=1003)                                   # child of the focus
        c.add(999, 1, "unrelated", t=1000)                              # not in the lineage
        c.add(300, 200, "curl", t=1002, cust="other", mach="m9", daddr="198.51.100.1", dport=80)   # another tenant, same pid
        return a

    def test_lineage_children_leaves_and_evidence(self):
        a = self.scenario(); g = G.build_graph(self.c, a, tenant="acme")
        ids = {n["id"] for n in g["nodes"]}
        self.assertTrue({"p:1", "p:100", "p:200", "p:300", "p:400", "n:203.0.113.9:443", "f:/tmp/payload"} <= ids)
        self.assertNotIn("p:999", ids)
        self.assertNotIn("n:198.51.100.1:80", ids)                      # another tenant's telemetry never enters
        spawn = {(e["source"], e["target"]) for e in g["edges"] if e["kind"] == "spawn"}
        self.assertEqual(spawn, {("p:1", "p:100"), ("p:100", "p:200"), ("p:200", "p:300"), ("p:300", "p:400")})
        conn = next(e for e in g["edges"] if e["kind"] == "connect")
        self.assertEqual(conn["count"], 2); self.assertTrue(conn["observed"])
        self.assertEqual(G.get_event(self.c, conn["evidence_event_id"], "acme")["daddr"], "203.0.113.9")   # an edge leads to its source event
        focus = next(n for n in g["nodes"] if n["focus"])
        self.assertEqual(focus["pid"], 300); self.assertEqual(focus["evidence"][0]["reason"], "C2 beacon pattern"); self.assertEqual(focus["max_score"], 90)

    def test_timeline_scope_order_and_cap(self):
        a = self.scenario(); t = G.build_timeline(self.c, a, tenant="acme")
        pids = {e["pid"] for e in t["events"]}
        self.assertNotIn(999, pids); self.assertTrue({200, 300, 400} <= pids)       # unrelated process left out; lineage kept
        self.assertEqual([e["received_at"] for e in t["events"]], sorted(e["received_at"] for e in t["events"]))
        self.assertTrue(any(e["alert"] and e["reason"] == "C2 beacon pattern" for e in t["events"]))
        self.assertTrue(all(e["peer"] != "198.51.100.1:80" for e in t["events"]))   # other tenant never appears
        self.assertIsNone(G.build_timeline(self.c, a, tenant="other"))
        small = G.build_timeline(self.c, a, tenant="acme", limit=2)
        self.assertEqual(len(small["events"]), 2); self.assertTrue(small["truncated"])

    def test_tenant_scoping_and_unknown_alert(self):
        a = self.scenario()
        self.assertIsNone(G.build_graph(self.c, a, tenant="other"))     # the alert belongs to acme
        self.assertIsNotNone(G.build_graph(self.c, a, tenant=None))     # operator
        self.assertIsNone(G.build_graph(self.c, 424242, tenant=None))
        self.assertIsNone(G.get_event(self.c, a, "other"))

    def test_window_excludes_far_events_and_unobserved_ancestors_are_marked(self):
        c = self.c; c.add(10, 5, "child", t=5000)                       # parent 5 never seen
        a = c.add(10, 5, "child", typ="detection", kind="alert", alert=True, score=80, t=5001); c.add(10, 5, "child", t=9000)
        g = G.build_graph(c, a, tenant="acme", window=60)
        n10 = next(n for n in g["nodes"] if n["id"] == "p:10")
        self.assertEqual(n10["events"], 2)                              # the t=9000 event is outside the window
        p5 = next(n for n in g["nodes"] if n["id"] == "p:5")
        self.assertFalse(p5["observed_events"]); self.assertIn("no events in window", p5["label"])

    def test_leaf_cap_per_process_and_global_node_cap_keep_processes(self):
        c = self.c; c.add(50, 1, "scanner", t=100)
        for i in range(30):
            for _ in range(i + 1):
                c.add(50, 1, "scanner", daddr="10.0.0.%d" % i, dport=22, t=100)
        a = c.add(50, 1, "scanner", typ="detection", kind="alert", alert=True, score=95, t=100)
        g = G.build_graph(c, a, tenant="acme")
        net = [n for n in g["nodes"] if n["kind"] == "network"]
        self.assertEqual(len(net), G.PER_PROCESS_LEAVES)
        self.assertEqual({n["label"] for n in net}, {"10.0.0.%d:22" % i for i in range(24, 30)})   # the busiest peers
        self.assertEqual(next(n for n in g["nodes"] if n["id"] == "p:50")["more"], 24)
        g2 = G.build_graph(c, a, tenant="acme", max_nodes=4)
        self.assertLessEqual(len(g2["nodes"]), 4); self.assertEqual(g2["truncated_nodes"], len(g["nodes"]) - len(g2["nodes"]))
        self.assertTrue(all(e["source"] in {n["id"] for n in g2["nodes"]} and e["target"] in {n["id"] for n in g2["nodes"]} for e in g2["edges"]))

    def test_pid_cycle_does_not_loop(self):
        c = self.c; c.add(7, 8, "a"); c.add(8, 7, "b"); a = c.add(7, 8, "a", typ="detection", kind="alert", alert=True, score=70)
        g = G.build_graph(c, a, tenant="acme")
        self.assertEqual(sorted(n["id"] for n in g["nodes"] if n["kind"] == "process"), ["p:7", "p:8"])


if __name__ == "__main__":
    unittest.main()
