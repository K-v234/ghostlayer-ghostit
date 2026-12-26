"""WI-PR-02: store coverage of the erasure. GHOST_PG_DSN to a *_test database (wiped).
   PYTHONPATH=.:db python3 -m unittest compliance.test_erasure_stores"""
import os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (os.path.join(ROOT, "db"), ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)
import psycopg
DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: the database name must end in _test")
import duckdb
import ghostit_db as G
import compliance_store as CS
import test_db as T
from compliance import erasure_api as E


class Stores(unittest.TestCase):
    def setUp(self):
        T.fresh()
        self.c = G.connect(DSN)
        self.c.autocommit = True
        self.c.execute("INSERT INTO fl_models (model_version, params, params_sha256, norm_mean, norm_std, reference_version, reference_root, statement, signature, signer) "
                       "VALUES (1, '\\x00', 'h', '\\x00', '\\x00', 'r', 'rr', 's', 'sig', 'k')")
        self.c.execute("INSERT INTO fl_rounds (base_version, base_sha256, spec) VALUES (1, 'h', '{}')")
        for cid, t in (("c-a", "tenant-a"), ("c-b", "tenant-b")):
            self.c.execute("INSERT INTO fl_clients (client_id, tenant_id, public_key) VALUES (%s, %s, 'k')", (cid, t))
            self.c.execute("INSERT INTO fl_updates (round_id, client_id, envelope, signature, n_samples) VALUES (1, %s, 'e', 's', 5)", (cid,))

    def tearDown(self):
        self.c.close()

    def test_federated_rows_of_the_customer_go_and_the_other_tenants_stay(self):
        r = CS.erase_customer(self.c, "tenant-a")
        self.assertEqual((r["federated_updates"], r["federated_clients"]), (1, 1))
        left = [x["client_id"] for x in self.c.execute("SELECT client_id FROM fl_clients").fetchall()]
        self.assertEqual(left, ["c-b"])
        self.assertEqual(self.c.execute("SELECT count(*) AS n FROM fl_updates").fetchone()["n"], 1)

    def test_the_record_says_what_it_did_not_cover(self):
        self.assertTrue(any("federated model weights" in x for x in E.NOT_COVERED))
        self.assertTrue(any("no tenant column" in x for x in E.NOT_COVERED))


class Provenance(unittest.TestCase):
    def mk(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "p.db")
        c = duckdb.connect(p)
        c.execute("CREATE TABLE prov_nodes (node_id VARCHAR PRIMARY KEY, ntype VARCHAR, attrs VARCHAR, ts DOUBLE, scope VARCHAR, source_event_id VARCHAR)")
        c.execute("CREATE TABLE prov_edges (edge_id VARCHAR PRIMARY KEY, src_id VARCHAR, dst_id VARCHAR, etype VARCHAR, ts DOUBLE, attrs VARCHAR, scope VARCHAR, source_event_id VARCHAR)")
        c.execute("INSERT INTO prov_nodes VALUES ('n1','p','{}',1,'tenant-a:m:b',NULL),('n2','p','{}',1,'tenant-ab:m:b',NULL),('n3','p','{}',1,NULL,NULL)")
        c.execute("INSERT INTO prov_edges VALUES ('e1','n1','n2','x',1,'{}','tenant-a:m:b',NULL)")
        c.close()
        return p

    def api(self):
        return E.ErasureAPI.__new__(E.ErasureAPI)        # no database connection needed for this step

    def test_prefix_exact_and_unscoped_rows_are_reported_not_hidden(self):
        os.environ["PROVENANCE_DB_PATH"] = self.mk()
        d, n = self.api()._erase_provenance("tenant-a")
        self.assertEqual((d["status"], d["nodes"], d["edges"], d["unattributable_rows"], n), ("done", 1, 1, 1, 2))
        c = duckdb.connect(os.environ["PROVENANCE_DB_PATH"])
        self.assertEqual(sorted(r[0] for r in c.execute("SELECT node_id FROM prov_nodes").fetchall()), ["n2", "n3"])

    def test_not_configured_and_failure_are_distinct(self):
        os.environ["PROVENANCE_DB_PATH"] = "/no/such/file"
        self.assertEqual(self.api()._erase_provenance("tenant-a")[0]["status"], "not_configured")
        bad = os.path.join(tempfile.mkdtemp(), "x.db")
        open(bad, "w").write("not a database")
        os.environ["PROVENANCE_DB_PATH"] = bad
        self.assertEqual(self.api()._erase_provenance("tenant-a")[0]["status"], "failed")


class Retry(unittest.TestCase):
    def setUp(self):
        T.fresh()

    def test_a_failed_erasure_is_retried_and_a_pending_one_is_left_alone(self):
        api = E.ErasureAPI(dsn=DSN, ch=None)
        calls = []
        names = ("_erase_postgres", "_erase_parquet", "_erase_objstore", "_erase_clickhouse", "_erase_legacy_events", "_erase_provenance")
        orig = {n: getattr(E.ErasureAPI, n) for n in names}
        state = {"fail": True}
        def pg(self_, cid):
            calls.append(cid)
            return ({"status": "failed", "reason": "down"}, 0) if state["fail"] else ({"status": "done"}, 0)
        E.ErasureAPI._erase_postgres = pg
        try:
            for name in ("_erase_parquet", "_erase_objstore", "_erase_clickhouse", "_erase_legacy_events", "_erase_provenance"):
                setattr(E.ErasureAPI, name, lambda s, c: ({"status": "not_configured"}, 0))
            r = api.request_erasure("tenant-a")
            self.assertEqual(r.status, "failed")
            waiting = api.create_erasure("tenant-b")            # awaiting the second operator
            state["fail"] = False
            done = api.retry_failed()
            self.assertEqual([d.status for d in done], ["complete"])
            self.assertEqual(api.get_status(waiting.erasure_id).status, "pending")
            self.assertNotIn("tenant-b", calls)
            self.assertEqual(api.retry_failed(), [])            # nothing left to retry
            # a run that died after starting: pending with a stale running mark is re-run, a fresh one is not
            crashed = api.create_erasure("tenant-c")
            with G.connect(DSN) as c:
                CS.mark_erasure_running(c, crashed.erasure_id)
            self.assertEqual(api.retry_failed(), [])            # started a moment ago: may still be running
            with G.connect(DSN) as c:
                c.execute("UPDATE erasure_records SET detail = jsonb_build_object('running_since', (now() - interval '2 hours')::text) WHERE erasure_id = %s", (crashed.erasure_id,))
            self.assertEqual([d.status for d in api.retry_failed()], ["complete"])
            self.assertEqual(api.get_status(waiting.erasure_id).status, "pending")
        finally:
            for n, f in orig.items():
                setattr(E.ErasureAPI, n, f)


if __name__ == "__main__":
    unittest.main()
