"""Two-person repair approval. Uses its own temporary schema, so it is safe on any database. Needs GHOST_TEST_DSN, or ghostit_db inside the service."""
import os, sys, time, unittest, uuid
sys.path.insert(0, os.path.dirname(__file__))
import repair_approval as R

SCHEMA = "ra_test_%d" % int(time.time())
DDL = """
CREATE TABLE tenants (tenant_id text PRIMARY KEY);
CREATE TABLE users (user_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), username text, tenant_id text REFERENCES tenants(tenant_id), status text NOT NULL DEFAULT 'active');
CREATE TABLE approvals (
    approval_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id text NOT NULL REFERENCES tenants(tenant_id), action text NOT NULL,
    subject_ref text NOT NULL DEFAULT '', payload jsonb NOT NULL DEFAULT '{}'::jsonb, requested_by uuid NOT NULL REFERENCES users(user_id),
    requested_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired','cancelled')),
    decided_by uuid REFERENCES users(user_id), decided_at timestamptz, decision_note text NOT NULL DEFAULT '',
    CONSTRAINT approvals_two_person CHECK (status NOT IN ('approved','rejected') OR (decided_by IS NOT NULL AND decided_by <> requested_by AND decided_at IS NOT NULL)));
CREATE FUNCTION approvals_final() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.status <> 'pending' THEN RAISE EXCEPTION 'approval % is already %', OLD.approval_id, OLD.status; END IF; RETURN NEW; END $$;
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
        cls.c.execute("INSERT INTO tenants VALUES ('t1')")
        def user(name, tenant=None, status="active"):
            return str(cls.c.execute("INSERT INTO users (username, tenant_id, status) VALUES (%s,%s,%s) RETURNING user_id", (name, tenant, status)).fetchone()["user_id"])
        cls.a, cls.b, cls.nope = user("op-a"), user("op-b"), user("op-noperm")
        cls.tenant_user, cls.off = user("tenant-u", "t1"), user("op-off", None, "disabled")
        cls.perms = {cls.a: {"approvals:decide"}, cls.b: {"approvals:decide"}, cls.nope: set(), cls.tenant_user: {"approvals:decide"}, cls.off: {"approvals:decide"}}
        cls.c.commit(); cls.c.execute("SET search_path TO " + SCHEMA)
        cls.log = []
        cls.audit = staticmethod(lambda c, ev, actor, tenant, subj, detail=None: cls.log.append((ev, actor)))
        cls.pf = staticmethod(lambda c, uid: cls.perms.get(str(uid), set()))

    @classmethod
    def tearDownClass(cls):
        cls.c.rollback(); cls.c.execute("DROP SCHEMA IF EXISTS %s CASCADE" % SCHEMA); cls.c.commit(); cls.c.close()

    def setUp(self):
        self.c.execute("SET search_path TO " + SCHEMA); self.c.execute("DELETE FROM approvals"); self.rid = str(uuid.uuid4())

    def first(self, user=None, **k):
        return R.first_approval(self.c, "t1", self.rid, user or self.a, audit=self.audit, **k)

    def second(self, aid, user, **k):
        return R.second_approval(self.c, aid, user, perms=self.pf, audit=self.audit, **k)

    def test_two_different_operators_approve(self):
        aid = self.first()
        p = R.pending(self.c, self.rid)
        self.assertEqual(str(p["approval_id"]), aid); self.assertEqual(p["requested_by_name"], "op-a")
        self.assertEqual(self.second(aid, self.b), "approved")
        self.assertIsNone(R.pending(self.c, self.rid))
        r = self.c.execute("SELECT status, decided_by FROM approvals WHERE approval_id = %s", (aid,)).fetchone()
        self.assertEqual((r["status"], str(r["decided_by"])), ("approved", self.b))

    def test_same_operator_cannot_approve_twice(self):
        aid = self.first()
        with self.assertRaises(ValueError) as cm: self.second(aid, self.a)
        self.assertIn("second operator", str(cm.exception))
        self.assertEqual(self.c.execute("SELECT status FROM approvals WHERE approval_id = %s", (aid,)).fetchone()["status"], "pending")

    def test_the_database_itself_refuses_self_approval(self):
        aid = self.first()
        import psycopg
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.c.execute("UPDATE approvals SET status='approved', decided_by=requested_by, decided_at=now() WHERE approval_id=%s", (aid,))
        self.c.rollback(); self.c.execute("SET search_path TO " + SCHEMA)

    def test_operator_without_permission_cannot_decide(self):
        aid = self.first()
        with self.assertRaises(ValueError) as cm: self.second(aid, self.nope)
        self.assertIn("approvals:decide", str(cm.exception))

    def test_only_active_platform_operators_count(self):
        with self.assertRaises(ValueError): self.first(self.tenant_user)
        with self.assertRaises(ValueError): self.first(self.off)
        aid = self.first()
        with self.assertRaises(ValueError): self.second(aid, self.tenant_user)
        with self.assertRaises(ValueError): self.second(aid, self.off)

    def test_expired_first_approval_is_not_usable(self):
        aid = self.first(ttl=-5)
        self.assertIsNone(R.pending(self.c, self.rid))
        with self.assertRaises(ValueError) as cm: self.second(aid, self.b)
        self.assertIn("expired", str(cm.exception))

    def test_decided_approval_cannot_be_reused(self):
        aid = self.first(); self.second(aid, self.b)
        with self.assertRaises(ValueError): self.second(aid, self.b)

    def test_cancel_closes_pending(self):
        aid = self.first()
        self.assertEqual(R.cancel(self.c, self.rid, self.b, audit=self.audit), 1)
        self.assertIsNone(R.pending(self.c, self.rid))
        with self.assertRaises(ValueError): self.second(aid, self.b)
        self.assertEqual(R.cancel(self.c, self.rid, self.b, audit=self.audit), 0)

    def test_approvals_are_per_repair(self):
        aid = self.first(); other = str(uuid.uuid4())
        self.assertIsNone(R.pending(self.c, other)); self.assertIsNotNone(R.pending(self.c, self.rid))

    def test_audit_trail(self):
        self.log.clear(); aid = self.first(); self.second(aid, self.b)
        self.assertEqual([e for e, _ in self.log], ["repair_first_approval", "repair_second_approval"])


if __name__ == "__main__":
    unittest.main()
