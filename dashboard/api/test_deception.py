"""python3 dashboard/api/test_deception.py (stdlib only)"""
import json, os, tempfile, unittest
import deception as d

REG = {"a1": {"token_id": "a1", "token_type": "file", "value": "/var/lib/x/.env", "description": "fake .env", "created_at": "2026-11-26T07:00:00+00:00", "hit_count": 2, "last_hit": "2026-11-26T08:00:00+00:00"},
       "b2": {"token_id": "b2", "token_type": "http", "value": "http:/admin", "description": "fake admin API", "created_at": "2026-11-26T07:01:00+00:00", "hit_count": 0, "last_hit": None}}
HIT = {"id": 5, "at": "2026-11-26 08:00:00", "file": "fake .env", "daddr": "local_process", "comm": "canary", "reasons": json.dumps(["canary_hit:file", "method:file_open", "fake .env"])}


class T(unittest.TestCase):
    def test_owner_sees_assets_and_hits(self):
        o = d.overview("t1", "t1", REG, [HIT])
        self.assertEqual([a["asset_id"] for a in o["assets"]], ["a1", "b2"])
        self.assertEqual(o["assets"][1]["target"], "/admin")
        self.assertEqual(o["interactions"][0]["method"], "file_open")
        self.assertTrue(next(c for c in o["components"] if c["name"] == "File canaries")["live"])
        self.assertFalse(next(c for c in o["components"] if c["name"] == "Honeypots")["live"])

    def test_other_tenant_sees_nothing(self):
        o = d.overview("t2", "t1", REG, [HIT])
        self.assertEqual(o["assets"], []); self.assertEqual(o["interactions"], []); self.assertTrue(o["note"])
        self.assertNotIn("a1", json.dumps(o)); self.assertNotIn("fake .env", json.dumps(o))

    def test_unreadable_registry_is_reported(self):
        o = d.overview("t1", "t1", None, [])
        self.assertFalse(o["registry_readable"]); self.assertEqual(o["assets"], [])

    def test_registry_loader(self):
        with tempfile.TemporaryDirectory() as p:
            f = os.path.join(p, "r.json"); open(f, "w").write(json.dumps(REG))
            self.assertEqual(len(d.load_registry(f)), 2)
            open(f, "w").write("{broken"); self.assertIsNone(d.load_registry(f))
            self.assertIsNone(d.load_registry(os.path.join(p, "missing.json")))

    def test_hit_query_is_time_bounded_and_tenant_scoped(self):
        self.assertIn("received_dt > now()", d.HIT_SQL); self.assertIn("customer_id = {t:String}", d.HIT_SQL)


if __name__ == "__main__":
    unittest.main()
