"""WI-PR-03: tenant A must not read or change tenant B's rows through the db layer.
Needs GHOST_PG_DSN to a scratch database whose name ends in _test (it drops the schema), like test_db.py.

Two groups: functions that take a tenant and MUST isolate (plain tests), and functions that take only an id and DO NOT
check the tenant today (expectedFailure: they document the gap; the day one is fixed its test starts passing and the
decorator must be removed - unittest then reports 'unexpected success')."""
import os
import unittest

import ghostit_db as G
import stores as S
import dashboard_queries as Q
import test_db as T   # for fresh(), inc(), DSN

A, B = "tenant-a", "tenant-b"


class CrossTenant(unittest.TestCase):
    def setUp(self):
        T.fresh()
        self.c = G.connect(T.DSN)
        self.c.autocommit = True
        S.upsert_endpoint(self.c, A, "ep1", hostname="a-host")
        S.upsert_endpoint(self.c, B, "ep1", hostname="b-host")   # same endpoint_id in both tenants on purpose
        S.upsert_incident(self.c, T.inc("ia", host="ha", tenant_id=A))
        S.upsert_incident(self.c, T.inc("ib", host="hb", tenant_id=B))

    def tearDown(self):
        self.c.close()

    # ---- must isolate
    def test_endpoint_reads_and_writes_stay_in_the_tenant(self):
        self.assertEqual([e["hostname"] for e in S.list_endpoints(self.c, A)], ["a-host"])
        self.assertEqual([e["hostname"] for e in S.list_endpoints(self.c, B)], ["b-host"])
        self.assertFalse(S.touch_endpoint(self.c, A, "only-in-b"))
        S.set_endpoint_status(self.c, A, "ep1", "isolated")
        self.assertNotEqual({e["status"] for e in S.list_endpoints(self.c, B)}, {"isolated"})

    def test_policies_are_per_tenant(self):
        S.publish_policy(self.c, A, "default", {"x": 1})
        self.assertIsNone(S.active_policy(self.c, B, "default"))
        with self.assertRaises(ValueError):
            S.activate_policy(self.c, B, "default", 1)

    def test_commands_are_claimed_only_by_their_own_tenant_endpoint(self):
        cid = S.enqueue_command(self.c, A, "ep1", "restart", {})
        self.assertEqual(S.claim_commands(self.c, B, "ep1"), [])          # same endpoint_id, other tenant
        self.assertEqual([str(r["command_id"]) for r in S.claim_commands(self.c, A, "ep1")], [cid])

    def test_dashboard_payload_with_a_tenant_returns_only_that_tenant(self):
        ids = {i["incident_id"] for i in Q.incidents_payload(self.c, tenant=A)["incidents"]}
        self.assertEqual(ids, {"ia"})
        self.assertEqual(Q.open_counts(self.c, tenant=B)[0], 1)

    # ---- formerly gaps: the tenant-scoped forms now isolate; the unscoped form stays all-tenant on purpose (engine internal)
    def test_get_and_close_incident_scoped_by_tenant(self):
        self.assertIsNone(S.get_incident(self.c, "ib", tenant=A))
        self.assertIsNotNone(S.get_incident(self.c, "ib", tenant=B))
        self.assertFalse(S.close_incident(self.c, "ib", tenant=A))
        self.assertFalse(S.get_incident(self.c, "ib")["closed"])
        self.assertTrue(S.close_incident(self.c, "ib", tenant=B))

    def test_complete_and_cancel_command_scoped_by_tenant_and_endpoint(self):
        cid = S.enqueue_command(self.c, A, "ep1", "restart", {})
        S.claim_commands(self.c, A, "ep1")
        self.assertFalse(S.complete_command(self.c, cid, True, tenant_id=B, endpoint_id="ep1"))
        self.assertFalse(S.complete_command(self.c, cid, True, tenant_id=A, endpoint_id="other"))
        self.assertFalse(S.cancel_command(self.c, cid, tenant_id=B))
        self.assertTrue(S.complete_command(self.c, cid, True, tenant_id=A, endpoint_id="ep1"))

    def test_erase_host_with_a_tenant_leaves_the_other_tenants_same_name_host(self):
        S.upsert_incident(self.c, T.inc("ib2", host="shared-name", tenant_id=B))
        S.upsert_incident(self.c, T.inc("ia2", host="shared-name", tenant_id=A))
        S.erase_host(self.c, "shared-name", tenant=A)
        left = {r["incident_id"] for r in self.c.execute("SELECT incident_id FROM incidents").fetchall()}
        self.assertIn("ib2", left)
        self.assertNotIn("ia2", left)

    def test_unscoped_calls_are_all_tenant_by_design_so_customer_paths_must_pass_a_tenant(self):
        self.assertEqual({i["incident_id"] for i in Q.incidents_payload(self.c)["incidents"]}, {"ia", "ib"})
        self.assertIsNotNone(S.get_incident(self.c, "ib"))


if __name__ == "__main__":
    unittest.main()
