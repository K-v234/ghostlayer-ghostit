"""WI-PL-02: failed Parquet files back off with jitter, give up after max attempts, and can be replayed by an operator.
GHOST_PG_DSN to a *_test database (wiped), run from db/."""
import os, unittest
from datetime import datetime, timezone
import ghostit_db as G
import event_catalogue as C
import test_db as T


def reg(c, path):
    C.register_file(c, dict(path=path, kind="raw", partition_hour=datetime(2026, 1, 1, tzinfo=timezone.utc), rows=5, min_id=1, max_id=5,
                            min_received=1, max_received=2, bytes=10))


class T1(unittest.TestCase):
    def setUp(self):
        T.fresh()
        self.c = G.connect(T.DSN)
        self.c.autocommit = True

    def tearDown(self):
        self.c.close()

    def paths(self):
        return [r["path"] for r in C.todo(self.c)]

    def test_a_failed_file_waits_then_becomes_due(self):
        reg(self.c, "a"); reg(self.c, "b")
        C.mark_failed(self.c, "a", "boom")
        self.assertEqual(self.paths(), ["b"])                      # a is backing off, b is untouched
        self.c.execute("UPDATE event_files SET last_attempt_at = now() - interval '2 hours' WHERE path = 'a'")
        self.assertEqual(sorted(self.paths()), ["a", "b"])        # past the maximum wait (1 h x1.5 would still be < 2 h only at attempt>=7; attempts=1 here)

    def test_backoff_grows_and_is_capped(self):
        self.assertEqual([C.backoff_seconds(i) for i in (0, 1, 2, 3)], [30, 60, 120, 240])
        self.assertEqual(C.backoff_seconds(30), 3600)

    def test_gives_up_after_max_attempts_and_replay_requeues_only_those(self):
        reg(self.c, "dead"); reg(self.c, "once")
        for _ in range(10):
            C.mark_failed(self.c, "dead", "x")
        C.mark_failed(self.c, "once", "x")
        self.c.execute("UPDATE event_files SET last_attempt_at = now() - interval '5 hours'")
        self.assertEqual(self.paths(), ["once"])                   # dead is never offered again on its own
        self.assertEqual([r["path"] for r in C.dead(self.c)], ["dead"])
        self.assertEqual(C.requeue_dead(self.c), 1)
        self.assertEqual(sorted(self.paths()), ["dead", "once"])
        self.assertEqual(C.dead(self.c), [])


if __name__ == "__main__":
    unittest.main()
