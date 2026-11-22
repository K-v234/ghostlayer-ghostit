"""Tests for db/detector_state.py (PostgreSQL store for checkpointed detector state).
  GHOST_PG_DSN=postgresql://.../ghostit_test python -m unittest test_detector_state -v     (from the db/ folder)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import time
import unittest

import psycopg

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import detector_state as DS   # noqa: E402
import ghostit_db as G        # noqa: E402


def setUpModule():
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    G.migrate(DSN)


def tearDownModule():
    if G._pool is not None:
        G._pool.close()


class Store(unittest.TestCase):
    def setUp(self):
        with G.connect(DSN) as c:
            c.execute("DELETE FROM detector_state")

    def test_migration_applied(self):
        with G.connect(DSN) as c:
            v = [r["version"] for r in c.execute("SELECT version FROM schema_migrations").fetchall()]
        self.assertIn("0004_detector_state", v)

    def test_empty(self):
        with G.connect(DSN) as c:
            self.assertEqual(DS.load_all(c), {})
            self.assertEqual(DS.save_many([], c), 0)

    def test_roundtrip_keeps_list_order_and_unicode(self):
        pairs = [[30, "bash"], [10, "sshd"], [20, "pythön"]]
        with G.connect(DSN) as c:
            DS.save_many([("pid_comm", 1, pairs), ("t1110", 1, {"1.2.3.4": [1.5, 2.5]})], c)
        with G.connect(DSN) as c:
            r = DS.load_all(c)
        self.assertEqual(r["pid_comm"]["payload"], pairs)
        self.assertEqual(r["t1110"]["payload"], {"1.2.3.4": [1.5, 2.5]})
        self.assertEqual(r["pid_comm"]["version"], 1)

    def test_upsert_replaces_payload_and_version(self):
        with G.connect(DSN) as c:
            DS.save_many([("chains", 1, [{"a": 1}])], c)
            DS.save_many([("chains", 2, [{"b": 2}])], c)
            r = DS.load_all(c)
        self.assertEqual(len(r), 1)
        self.assertEqual((r["chains"]["version"], r["chains"]["payload"]), (2, [{"b": 2}]))

    def test_age_comes_from_the_database_clock(self):
        with G.connect(DSN) as c:
            DS.save_many([("chains", 1, [])], c)
        time.sleep(1.2)
        with G.connect(DSN) as c:
            self.assertGreaterEqual(DS.load_all(c)["chains"]["age_s"], 1.0)

    def test_failed_batch_leaves_previous_checkpoint_intact(self):
        with G.connect(DSN) as c:
            DS.save_many([("chains", 1, ["old"])], c)
        with self.assertRaises(Exception):
            with G.connect(DSN) as c:
                DS.save_many([("chains", 1, ["new"]), ("bad", 1, {1, 2})], c)   # a set is not JSON
        with G.connect(DSN) as c:
            self.assertEqual(DS.load_all(c)["chains"]["payload"], ["old"])

    def test_pool_path(self):
        os.environ["GHOST_PG_DSN"] = DSN
        DS.save_many([("t1110", 1, {"x": [1.0]})])
        self.assertEqual(DS.load_all()["t1110"]["payload"], {"x": [1.0]})


if __name__ == "__main__":
    unittest.main()
