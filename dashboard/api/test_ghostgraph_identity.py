import unittest
from chdb import session  # noqa: F401
import ghostgraph as G
from test_ghostgraph import Local
B = "3b0ce21e-d4dc-4382-bb7c-4bef6da0b18b"; B8 = B[:8]

def ids(g): return {n["id"] for n in g["nodes"]}

class Identity(unittest.TestCase):
    def test_reused_pid_is_two_processes(self):
        c = Local()
        c.add(200, 1, "bash", t=990, boot=B, start=100, pstart=10, uuid="p1")
        c.add(300, 200, "curl", daddr="203.0.113.9", dport=443, t=1000, boot=B, start=1000, pstart=100, uuid="a1")
        c.add(300, 200, "nc", daddr="198.51.100.7", dport=4444, t=1001, boot=B, start=5000, pstart=100, uuid="b1")
        a = c.add(300, 200, "nc", typ="detection", kind="alert", alert=True, score=90, reasons="x", t=1002, boot=B, start=5000, pstart=100, uuid="b2")
        g = G.build_graph(c, a)
        self.assertIn("p:300@5000/" + B8, ids(g)); self.assertNotIn("p:300@1000/" + B8, ids(g))
        self.assertIn("198.51.100.7:4444", {n["label"] for n in g["nodes"]}); self.assertNotIn("203.0.113.9:443", {n["label"] for n in g["nodes"]})
        spawn = [e for e in g["edges"] if e["kind"] == "spawn"][0]
        self.assertEqual((spawn["source"], spawn["target"], spawn["evidence_event_uuid"]), ("p:200@100/" + B8, "p:300@5000/" + B8, "b1"))

    def test_parent_named_exactly_by_start_time(self):
        c = Local()
        c.add(200, 1, "bash", t=990, boot=B, start=100, pstart=10); c.add(200, 1, "zsh", t=995, boot=B, start=700, pstart=10)
        a = c.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, t=1000, boot=B, start=900, pstart=700)
        g = G.build_graph(c, a)
        self.assertIn("p:200@700/" + B8, ids(g)); self.assertNotIn("p:200@100/" + B8, ids(g))

    def test_parent_without_start_is_the_latest_one_not_newer_than_the_child(self):
        for child_start, want in ((900, 700), (300, 100)):
            c = Local()
            c.add(200, 1, "bash", t=990, boot=B, start=100, pstart=10); c.add(200, 1, "zsh", t=995, boot=B, start=700, pstart=10)
            a = c.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, t=1000, boot=B, start=child_start, pstart=0)
            g = G.build_graph(c, a)
            self.assertIn("p:200@%d/%s" % (want, B8), ids(g))

    def test_alert_without_identity_joins_its_process(self):
        c = Local()
        c.add(200, 1, "bash", t=990, boot=B, start=100, pstart=10)
        c.add(300, 200, "curl", t=1000, boot=B, start=900, pstart=100, uuid="r1")
        a = c.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, reasons="beacon", t=1001)
        g = G.build_graph(c, a)
        node = [n for n in g["nodes"] if n["id"] == "p:300@900/" + B8][0]
        self.assertTrue(node["focus"]); self.assertEqual(node["evidence"][0]["id"], a)
        self.assertEqual(len([n for n in g["nodes"] if n["kind"] == "process" and n["pid"] == 300]), 1)

    def test_old_rows_keep_old_ids_and_edges_carry_uuid(self):
        c = Local()
        c.add(200, 1, "bash", t=990); c.add(300, 200, "curl", daddr="203.0.113.9", dport=443, t=1000, uuid="u9")
        a = c.add(300, 200, "curl", typ="detection", kind="alert", alert=True, score=90, t=1001)
        g = G.build_graph(c, a)
        self.assertEqual({"p:200", "p:300"} <= ids(g), True)
        self.assertEqual([e for e in g["edges"] if e["kind"] == "connect"][0]["evidence_event_uuid"], "u9")

if __name__ == "__main__":
    unittest.main()
