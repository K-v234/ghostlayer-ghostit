"""Revoking agents: status + audit in the database, the gateway deny-list file, and the command channel's refusal.
Run (repo root):  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_revocation -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import os
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

import ghostit_db as G                                                   # noqa: E402
from control import commands, revocation as R                            # noqa: E402
from gcrf.test_endpoint import T, E, SIGNER, setUpModule, tearDownModule  # noqa: E402,F401
from gcrf.test_isolation_desk import Desk                                # noqa: E402


class File(unittest.TestCase):
    def test_the_block_is_appended_then_replaced_and_hand_written_lines_survive(self):
        t1 = R.render("# my notes\nserial:abcd\n", ["acme/pc-2", "acme/pc-1"])
        self.assertTrue(t1.startswith("# my notes\nserial:abcd\n\n" + R.BEGIN))
        self.assertIn("acme/pc-1\nacme/pc-2\n", t1)
        t2 = R.render(t1 + "tenant-x/*\n", ["acme/pc-3"])
        self.assertIn("acme/pc-3", t2)
        self.assertNotIn("acme/pc-1", t2)
        self.assertIn("serial:abcd", t2)
        self.assertTrue(t2.rstrip().endswith("tenant-x/*"))
        self.assertEqual(t2.count(R.BEGIN), 1)

    def test_an_empty_list_leaves_an_empty_block(self):
        self.assertEqual(R.render("", []), R.BEGIN + "\n" + R.END + "\n")

    def test_sync_is_atomic_idempotent_and_world_readable(self):
        d = tempfile.mkdtemp()
        f = os.path.join(d, "revoked.txt")
        self.assertTrue(R.sync(f, ["acme/pc-1"]))
        self.assertFalse(R.sync(f, ["acme/pc-1"]))
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o644)
        self.assertEqual([x for x in os.listdir(d)], ["revoked.txt"])
        self.assertTrue(R.sync(f, []))
        self.assertNotIn("acme/pc-1", open(f).read())


class Db(Desk):
    def status(self):
        with G.connect() as c:
            return c.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (T, E)).fetchone()["status"]

    def test_revoke_sets_the_status_audits_it_and_lists_the_endpoint(self):
        with G.connect() as c:
            self.assertEqual(R.revoke(c, T, E, "alice", "stolen laptop"), "active")
            self.assertEqual(R.db_entries(c), ["%s/%s" % (T, E)])
        self.assertEqual(self.status(), "revoked")
        ev = [d for e, d in self.audit_events() if e == "endpoint_revoked"]
        self.assertEqual((ev[0]["previous_status"], ev[0]["reason"]), ("active", "stolen laptop"))

    def test_revoke_needs_a_name_a_real_endpoint_and_is_not_repeated(self):
        with G.connect() as c:
            with self.assertRaises(R.RevocationError):
                R.revoke(c, T, E, "")
            with self.assertRaises(R.RevocationError):
                R.revoke(c, T, "nope", "alice")
            R.revoke(c, T, E, "alice")
            with self.assertRaises(R.RevocationError):
                R.revoke(c, T, E, "alice")

    def test_a_revoked_endpoint_can_no_longer_be_given_commands(self):
        with G.connect() as c:
            R.revoke(c, T, E, "alice")
        with G.connect() as c:
            with self.assertRaises(commands.CommandError):
                commands.enqueue(c, SIGNER, T, E, "ping", {}, "alice", 60)

    def test_reinstate_only_lifts_a_revocation_and_is_audited(self):
        with G.connect() as c:
            with self.assertRaises(R.RevocationError):
                R.reinstate(c, T, E, "alice")
            R.revoke(c, T, E, "alice")
            R.reinstate(c, T, E, "bob", "recovered")
            self.assertEqual(R.db_entries(c), [])
        self.assertEqual(self.status(), "active")
        self.assertIn("endpoint_reinstated", [e for e, _ in self.audit_events()])


if __name__ == "__main__":
    unittest.main()
