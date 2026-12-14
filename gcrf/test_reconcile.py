"""Isolations past their deadline are reconciled: the agent already lifted them, the database must follow.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_reconcile -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from gcrf import isolation_desk as D                                     # noqa: E402
from gcrf import reconcile as R                                          # noqa: E402
from gcrf.executor import ChannelError                                   # noqa: E402
from gcrf.test_endpoint import T, E, setUpModule, tearDownModule         # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


class Reconcile(Desk):
    def setUp(self):
        super().setUp()
        R._last.clear()

    def isolated(self):
        """An endpoint really isolated through the desk (approved by a named human), with its fake agent."""
        ag = self.iso_agent()
        pid, _ = D.propose(T, E, "bob", "suspected compromise", "operator")
        D.approve(pid, "alice", "confirmed")
        self.assertEqual(D.execute_approved(self.adapters(), simulate=False), 1)
        self.assertEqual(self.status(), "isolated")
        return ag

    def outcome(self):
        with G.connect() as c:
            return c.execute("SELECT outcome, released_by FROM response_outcomes").fetchone()

    def test_nothing_is_sent_before_the_deadline_and_its_grace(self):
        ag = self.isolated()
        before = list(ag.seen)
        for later in (10, 3600, 3600 + 100):
            self.assertEqual(R.cycle(self.adapters(), False, now=lambda: time.time() + later), 0)
        self.assertEqual((self.status(), ag.seen), ("isolated", before))

    def test_after_the_deadline_the_release_is_confirmed_by_the_agent_and_the_database_follows(self):
        ag = self.isolated()
        self.assertEqual(R.cycle(self.adapters(), False, now=lambda: time.time() + 3600 + 150), 1)
        self.assertEqual(self.status(), "active")
        self.assertFalse(ag.iso)
        self.assertEqual(ag.seen[-2:], ["release_isolation", "report_status"])
        o = self.outcome()
        self.assertEqual((o["outcome"], o["released_by"]), ("released", "gcrf-deadline"))
        events = [e for e, _ in self.audit_events()]
        self.assertIn("released_by_gcrf", events)
        self.assertIn("isolation_deadline_reconciled", events)
        self.assertEqual(R.cycle(self.adapters(), False, now=lambda: time.time() + 9000), 0)      # an active endpoint is not touched again

    def test_simulation_never_reconciles(self):
        self.isolated()
        self.assertEqual(R.cycle(self.adapters(), True, now=lambda: time.time() + 99999), 0)
        self.assertEqual(self.status(), "isolated")

    def test_an_unreachable_agent_leaves_the_endpoint_isolated_and_is_retried_later_not_every_cycle(self):
        self.isolated()
        ad = self.adapters()
        calls = []

        def broken(holder="x"):
            calls.append(holder)
            raise ChannelError("agent unreachable")
        ad[next(iter(ad))][1].release_isolation = broken
        far = time.time() + 3600 + 150
        self.assertEqual(R.cycle(ad, False, now=lambda: far), 0)
        self.assertEqual(R.cycle(ad, False, now=lambda: far + 30), 0)            # inside the retry pause: no second attempt
        self.assertEqual((len(calls), self.status()), (1, "isolated"))
        self.assertEqual(R.cycle(ad, False, now=lambda: far + 700), 0)
        self.assertEqual(len(calls), 2)                                          # after the pause it tries again

    def test_an_endpoint_marked_isolated_without_any_recorded_deadline_is_left_alone(self):
        self.iso_agent()
        with G.connect() as c:
            c.execute("UPDATE endpoints SET status = 'isolated' WHERE tenant_id = %s AND endpoint_id = %s", (T, E))
        self.assertEqual(R.cycle(self.adapters(), False, now=lambda: time.time() + 99999), 0)
        self.assertEqual(self.status(), "isolated")

    def test_the_deadline_comes_from_the_agents_own_answer(self):
        self.isolated()
        with G.connect() as c:
            due = R.deadline(c, T, E)
        self.assertTrue(time.time() + 3000 < due < time.time() + 3700)


if __name__ == "__main__":
    unittest.main()
