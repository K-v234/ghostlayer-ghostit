import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PROVENANCE_DB_PATH", os.path.join(tempfile.mkdtemp(), "p.db"))
import store as S
import explain_payload as X


class T(unittest.TestCase):
    def setUp(self):
        self.s = S.ProvenanceStore(os.path.join(tempfile.mkdtemp(), "p.db"))
        self.cat = os.path.join(tempfile.mkdtemp(), "c.json")
        os.environ["GCRF_CRITICALITY_FILE"] = self.cat

    def graph(self, with_event=True):
        for n in ("p", "f"):
            self.s.save_node(n, "x", {}, 1.0, scope="a:m:b")
        self.s.save_edge("p", "f", "write", 1.0, scope="a:m:b", source_event_id="ebpf.b.1" if with_event else "")

    def test_explanation_lists_the_event_ids_that_built_it(self):
        self.graph()
        r = X.explanation_for(self.s, "p")
        self.assertEqual(r["event_ids"], ["ebpf.b.1"])
        self.assertTrue(r["complete"])

    def test_edges_without_an_event_id_make_it_incomplete_not_hidden(self):
        self.graph(with_event=False)
        r = X.explanation_for(self.s, "p")
        self.assertFalse(r["complete"])
        self.assertEqual(len(r["missing"]), 1)

    def test_context_comes_only_from_the_catalog_and_unknown_is_unknown(self):
        self.graph()
        self.assertFalse(X.explanation_for(self.s, "p", "endpoint:a/m")["context"]["known"])
        with open(self.cat, "w") as f:
            json.dump({"endpoint:a/m": {"owner": "ops@x", "criticality_score": 30, "blast_radius": 1, "dependencies_known": True}}, f)
        c = X.explanation_for(self.s, "p", "endpoint:a/m")["context"]
        self.assertEqual((c["known"], c["owner"], c["criticality_score"]), (True, "ops@x", 30))

    def test_empty_graph_is_not_complete(self):
        self.assertFalse(X.explanation_for(self.s, "nothing")["complete"])


if __name__ == "__main__":
    unittest.main()
