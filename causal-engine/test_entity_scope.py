"""WI-CA-01: python3 -m unittest test_entity_scope (from causal-engine/). The same pid on two tenants, machines or boots never shares a node or an edge."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import entity_key as K
from graph import ProvenanceGraph


def ev(t, m, b, pid, ppid=1, etype="exec", **kw):
    d = {"customer_id": t, "machine_id": m, "boot_id": b, "pid": pid, "ppid": ppid, "event_type": etype, "ts": 1.0, "comm": "x", "proc_start_ns": 5}
    d.update(kw)
    return d


class T(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(K.process_key(ev("a", "m", "b1", 7)), "a:m:b1:7:5")
        self.assertEqual(K.process_key({"pid": 7}), "pid:7")           # legacy event keeps the legacy key
        self.assertNotEqual(K.process_key(ev("a", "m", "b1", 7)), K.process_key(ev("b", "m", "b1", 7)))
        self.assertNotEqual(K.process_key(ev("a", "m", "b1", 7)), K.process_key(ev("a", "m", "b2", 7)))

    def test_same_pid_on_two_tenants_is_two_nodes_with_no_cross_edge(self):
        g = ProvenanceGraph()
        for t in ("a", "b"):
            g.add_event(ev(t, "m", "b1", 7, etype="exec"))
            g.add_event(ev(t, "m", "b1", 7, etype="write", path="/etc/passwd"))
        procs = [n for n in g.nodes if n.startswith("proc:")]
        files = [n for n in g.nodes if n.startswith("file:")]
        self.assertEqual((len(procs), len(files)), (2, 2))               # file nodes are scoped too: no shared node across tenants
        for e in g.edges:
            self.assertEqual(e.src_id.split(":")[1], e.dst_id.split(":")[1].split("|")[0] if e.dst_id.startswith("file:") else e.src_id.split(":")[1])

    def test_parent_lookup_does_not_cross_boots(self):
        g = ProvenanceGraph()
        g.add_event(ev("a", "m", "b1", 1, ppid=0))
        g.add_event(ev("a", "m", "b2", 7, ppid=1))                         # pid 1 exists only in boot b1
        self.assertEqual([e for e in g.edges if e.etype.name == "SPAWNED"], [])
        g.add_event(ev("a", "m", "b2", 1, ppid=0))
        g.add_event(ev("a", "m", "b2", 8, ppid=1))
        self.assertEqual(len([e for e in g.edges if e.etype.name == "SPAWNED"]), 1)

    def test_subgraph_is_per_scope(self):
        g = ProvenanceGraph()
        g.add_event(ev("a", "m", "b1", 7))
        g.add_event(ev("b", "m", "b1", 7))
        sa = g.get_subgraph(7, scope=K.scope_of(ev("a", "m", "b1", 7)))
        self.assertEqual(len(sa["nodes"]), 1)
        self.assertIn("a:m:b1", str(sa["nodes"][0]))

    def test_legacy_events_still_work(self):
        g = ProvenanceGraph()
        g.add_event({"event_type": "exec", "pid": 3, "ppid": 0, "comm": "x", "ts": 1.0})
        g.add_event({"event_type": "write", "pid": 3, "path": "/f", "ts": 2.0})
        self.assertIn("proc:3", g.nodes)
        self.assertIn("file:/f", g.nodes)
        self.assertEqual(len(g.edges), 1)


if __name__ == "__main__":
    unittest.main()
