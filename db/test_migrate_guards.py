"""REL-11 / REL-12. The prefix test needs no database; the lock test needs GHOST_PG_DSN (a *_test database)."""
import os
import unittest

import ghostit_db as G


class Prefixes(unittest.TestCase):
    def test_real_migrations_are_clean(self):
        G.check_prefixes([f.stem for f in G.MIGRATIONS_DIR.glob("*.sql")])

    def test_new_duplicate_number_is_refused(self):
        with self.assertRaises(RuntimeError) as cm:
            G.check_prefixes(["0016_a", "0017_b", "0017_c"])
        self.assertIn("0017", str(cm.exception))

    def test_the_known_legacy_duplicate_is_still_allowed(self):
        G.check_prefixes(["0008_identity", "0008_tenant_backfill", "0009_x"])

    def test_a_file_without_a_number_is_refused(self):
        with self.assertRaises(RuntimeError):
            G.check_prefixes(["0001_a", "extra"])


@unittest.skipUnless(os.environ.get("GHOST_PG_DSN", "").split("?")[0].endswith("_test") or "_test" in os.environ.get("GHOST_PG_DSN", ""), "needs a *_test database")
class Lock(unittest.TestCase):
    def test_a_stuck_holder_gives_a_clear_error_instead_of_hanging(self):
        import psycopg
        dsn = os.environ["GHOST_PG_DSN"]
        with psycopg.connect(dsn, autocommit=True) as holder:
            holder.execute("SELECT pg_advisory_lock(%s)", (G._LOCK_KEY,))
            with self.assertRaises(RuntimeError) as cm:
                G.migrate(dsn, lock_wait_s=1)
            self.assertIn("migration lock", str(cm.exception))
        G.migrate(dsn, lock_wait_s=5)           # holder gone: works


if __name__ == "__main__":
    unittest.main()
