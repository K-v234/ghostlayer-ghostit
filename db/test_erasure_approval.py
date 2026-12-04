"""Two-person erasure approval. Uses its own temporary schema, so it is safe on any database. Needs GHOST_TEST_DSN, or ghostit_db inside the service."""
import os, sys, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import erasure_approval as R

SCHEMA = "ea_test_%d" % int(time.time())
DDL = """
CREATE TABLE tenants (tenant_id text PRIMARY KEY);
CREATE TABLE users (user_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), username text, tenant_id text REFERENCES tenants(tenant_id), status text NOT NULL DEFAULT 'active');
CREATE TABLE approvals (
    approval_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id text NOT NULL REFERENCES tenants(tenant_id), action text NOT NULL,
    subject_ref text NOT NULL DEFAULT '', payload jsonb NOT NULL DEFAULT '{}'::jsonb, requested_by uuid NOT NULL REFERENCES users(user_id),
    requested_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired','cancelled')),
    decided_by uuid REFERENCES users(user_id), decided_at timestamptz, decision_note text NOT NULL DEFAULT '',
    CONSTRAINT approvals_two_person CHECK (status NOT IN ('approved','rejected') OR (decided_by IS NOT NULL AND decided_by <> requested_by)));
CREATE FUNCTION approvals_final() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.status <> 'pending' THEN RAISE EXCEPTION 'approval % is already final', OLD.approval_id; END IF; RETURN NEW; END $$;
CREATE TRIGGER approvals_final_t BEFORE UPDATE ON approvals FOR EACH ROW EXECUTE FUNCTION approvals_final();
"""


def connect():
    dsn = os.environ.get("GHOST_TEST_DSN")
    if dsn:
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(dsn, row_factory=dict_row)
    sys.path[:0] = ["/app/db"]
    import ghostit_db
    return ghostit_db.connect()


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = connect()
        cls.c.execute("CREATE SCHEMA " + SCHEMA); cls.c.execute("SET search_path TO " + SCHEMA); cls.c.execute(DDL)
        cls.c.execute("INSERT INTO tenants VALUES ('t1'), ('t2')")
        def user(name, tenant=None, status="active"):
            return str(cls.c.execute("INSERT INTO users (username, tenant_id, status) VALUES (%s,%s,%s) RETURNING user_id", (name, tenant, status)).fetchone()["user_id"])
        cls.a, cls.b, cls.nope = user("op-a"), user("op-b"), user("op-noperm")
        cls.tenant_user, cls.off = user("tenant-u", "t1"), user("op-off", None, "disabled")
        cls.perms = {cls.a: {"approvals:decide"}, cls.b: {"approvals:decide"}, cls.nope: set(), cls.tenant_user: {"approvals:decide"}, cls.off: {"approvals:decide"}}
        cls.c.commit(); cls.c.execute("SET search_path TO " + SCHEMA)
        cls.log = []

    @classmethod
    def tearDownClass(cls):
        cls.c.rollback(); cls.c.execute("DROP SCHEMA %s CASCADE" % SCHEMA); cls.c.commit(); cls.c.close()

    def setUp(self):
        self.c.execute("DELETE FROM approvals") if False else None

    def audit(self, conn, event, actor, tenant, subject, detail):
        self.log.append(event)

    def perms_of(self, conn, uid):
        return self.perms[str(uid)]

    def fresh(self, tenant="t1", by=None, ttl=3600):
        self.c.execute("ALTER TABLE approvals DISABLE TRIGGER approvals_final_t")
        self.c.execute("DELETE FROM approvals")
        self.c.execute("ALTER TABLE approvals ENABLE TRIGGER approvals_final_t")
        return R.request(self.c, tenant, by or self.a, ttl=ttl, audit=self.audit)

    def test_request_opens_a_pending_approval_and_is_audited(self):
        aid, new = self.fresh()
        self.assertTrue(new)
        self.assertEqual(self.c.execute("SELECT status, subject_ref FROM approvals WHERE approval_id=%s", (aid,)).fetchone(), {"status": "pending", "subject_ref": "t1"})
        self.assertIn("erasure_requested", self.log)

    def test_repeating_the_request_returns_the_same_approval(self):
        aid, _ = self.fresh()
        again, new = R.request(self.c, "t1", self.b, audit=self.audit)
        self.assertEqual((aid, new), (again, False))

    def test_unknown_customer_is_refused(self):
        with self.assertRaises(ValueError):
            R.request(self.c, "no-such-tenant", self.a, audit=self.audit)

    def test_tenant_users_and_disabled_operators_cannot_request(self):
        for u in (self.tenant_user, self.off):
            with self.assertRaises(ValueError):
                R.request(self.c, "t1", u, audit=self.audit)

    def test_requester_cannot_approve_own_request(self):
        aid, _ = self.fresh()
        with self.assertRaises(ValueError):
            R.approve(self.c, aid, self.a, perms=self.perms_of, audit=self.audit)
        self.assertEqual(self.c.execute("SELECT status FROM approvals WHERE approval_id=%s", (aid,)).fetchone()["status"], "pending")

    def test_second_operator_without_permission_or_not_an_operator_is_refused(self):
        aid, _ = self.fresh()
        for u in (self.nope, self.tenant_user, self.off):
            with self.assertRaises(ValueError):
                R.approve(self.c, aid, u, perms=self.perms_of, audit=self.audit)

    def test_a_different_operator_approves_and_gets_the_customer_to_erase(self):
        aid, _ = self.fresh(tenant="t2")
        self.assertEqual(R.approve(self.c, aid, self.b, "ok", perms=self.perms_of, audit=self.audit), "t2")
        row = self.c.execute("SELECT status, decided_by FROM approvals WHERE approval_id=%s", (aid,)).fetchone()
        self.assertEqual((row["status"], str(row["decided_by"])), ("approved", self.b))
        self.assertIn("erasure_approved", self.log)

    def test_an_approval_cannot_be_used_twice(self):
        aid, _ = self.fresh()
        R.approve(self.c, aid, self.b, perms=self.perms_of, audit=self.audit)
        with self.assertRaises(ValueError):
            R.approve(self.c, aid, self.b, perms=self.perms_of, audit=self.audit)

    def test_expired_request_cannot_be_approved(self):
        aid, _ = self.fresh(ttl=-5)
        with self.assertRaises(ValueError):
            R.approve(self.c, aid, self.b, perms=self.perms_of, audit=self.audit)

    def test_rejection_needs_a_different_operator(self):
        aid, _ = self.fresh()
        with self.assertRaises(ValueError):
            R.reject(self.c, aid, self.a, perms=self.perms_of, audit=self.audit)
        self.assertEqual(R.reject(self.c, aid, self.b, "no", perms=self.perms_of, audit=self.audit), "rejected")

    def test_only_the_requester_can_cancel(self):
        aid, _ = self.fresh()
        with self.assertRaises(ValueError):
            R.cancel(self.c, aid, self.b, audit=self.audit)
        self.assertEqual(R.cancel(self.c, aid, self.a, audit=self.audit), "cancelled")

    def test_the_database_itself_forbids_self_approval(self):
        import psycopg
        aid, _ = self.fresh()
        with self.assertRaises(psycopg.errors.CheckViolation):
            with self.c.transaction():
                self.c.execute("UPDATE approvals SET status='approved', decided_by=requested_by WHERE approval_id=%s", (aid,))

    def test_pending_lists_only_live_requests(self):
        aid, _ = self.fresh()
        self.assertEqual([str(r["approval_id"]) for r in R.pending(self.c)], [aid])
        R.cancel(self.c, aid, self.a, audit=self.audit)
        self.assertEqual(R.pending(self.c), [])


if __name__ == "__main__":
    unittest.main()
