"""The command-line approval of a GCRF repair follows the same two-person rule as the dashboard (GCRF-08/09).
Real PostgreSQL, same setup as test_gcrf:  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_recovery_approval_cli"""
import os
import sys
import unittest

import psycopg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)
DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import ghostit_db as G          # noqa: E402
from gcrf import store          # noqa: E402


def user(c, name, tenant=None, status="active", role="platform_admin"):
    uid = c.execute("INSERT INTO users (username, tenant_id, password_hash, display_name, status) VALUES (%s,%s,'!',%s,%s) RETURNING user_id",
                    (name, tenant, name, status)).fetchone()["user_id"]
    if role:
        c.execute("INSERT INTO user_roles (user_id, role) VALUES (%s,%s)", (uid, role))
    return uid


class T(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        with G.connect() as c:
            c.execute("INSERT INTO tenants (tenant_id, name) VALUES ('t1','T1')")
            user(c, "op-alice")
            user(c, "op-bob")
            user(c, "op-viewer", role=None)
            user(c, "op-off", status="disabled")
        self.rid = store.new_recovery("t1", "kafka:x", None, {}, True, state="awaiting_approval")

    def state(self):
        return store.get_recovery(self.rid)

    def test_one_operator_alone_cannot_approve(self):
        self.assertEqual(store.approve_by_operator(self.rid, "op-alice")[0], "first")
        self.assertEqual(self.state()["state"], "awaiting_approval")
        st, why = store.approve_by_operator(self.rid, "op-alice")          # the same person again
        self.assertEqual(st, "refused")
        self.assertIn("own request", why)
        self.assertEqual(self.state()["state"], "awaiting_approval")

    def test_a_second_operator_completes_it(self):
        store.approve_by_operator(self.rid, "op-alice")
        st, _ = store.approve_by_operator(self.rid, "op-bob")
        self.assertEqual(st, "approved")
        r = self.state()
        self.assertEqual(r["state"], "approved")
        self.assertEqual(r["approved_by"], "op-alice + op-bob")

    def test_free_text_names_and_unfit_accounts_are_refused(self):
        for who in ("keerthi", "", "  ", "op-off", "op-viewer"):
            st, _ = store.approve_by_operator(self.rid, who)
            self.assertEqual(st, "refused", who)
        self.assertEqual(self.state()["state"], "awaiting_approval")
        with G.connect() as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM approvals").fetchone()["n"], 0)

    def test_a_repair_not_awaiting_approval_is_refused(self):
        rid = store.new_recovery("t1", "kafka:y", None, {}, True, state="started")
        self.assertEqual(store.approve_by_operator(rid, "op-alice")[0], "refused")


if __name__ == "__main__":
    unittest.main()
