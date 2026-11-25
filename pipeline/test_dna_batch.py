"""Run inside the pipeline image (needs duckdb): python pipeline/test_dna_batch.py"""
import ast, os, threading, time, unittest
import duckdb

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()


def _helper():
    node = [n for n in ast.parse(SRC).body if isinstance(n, ast.FunctionDef) and n.name == "_dna_observe_n"][0]
    ns = {"time": time}
    exec(compile(ast.Module([node], []), "h", "exec"), ns)
    return ns["_dna_observe_n"]


class Fake:
    def __init__(self):
        self.conn = duckdb.connect(":memory:")
        self._lock = threading.Lock()
        self.conn.execute("CREATE TABLE profile_observations (comm VARCHAR NOT NULL, parent_comm VARCHAR, event_type VARCHAR, path_prefix VARCHAR, ts DOUBLE NOT NULL)")


class DnaBatch(unittest.TestCase):
    def setUp(self):
        self.f, self.h = Fake(), _helper()

    def rows(self):
        return self.f.conn.execute("SELECT comm, parent_comm, event_type, path_prefix, ts FROM profile_observations").fetchall()

    def test_k_identical_rows_with_the_same_values_as_observe(self):
        self.h(self.f, "bash", "sshd", "execve", "/usr/local/bin/tool/x", 5)
        r = self.rows()
        self.assertEqual(len(r), 5)
        self.assertTrue(all(x[:4] == ("bash", "sshd", "execve", "/usr/local") for x in r))   # same 3-segment prefix rule as observe()
        self.assertTrue(all(abs(x[4] - time.time()) < 5 for x in r))

    def test_empty_path_gives_empty_prefix(self):
        self.h(self.f, "a", "b", "c", "", 1)
        self.assertEqual(self.rows()[0][3], "")

    def test_cap_sized_batch_is_one_fast_statement(self):
        t = time.time(); self.h(self.f, "a", "b", "c", "/x/y/z", 1000)
        self.assertEqual(len(self.rows()), 1000)
        self.assertLess(time.time() - t, 1.0)

    def test_route_no_longer_loops_per_count(self):
        self.assertNotIn("dna.observe(comm, parent_comm, event_type, path)", SRC)
        self.assertIn("_dna_observe_n(dna, comm, parent_comm, event_type, path, k)", SRC)
        self.assertIn("max(1, min(count, 1000))", SRC)       # the cap is unchanged


if __name__ == "__main__":
    unittest.main()
