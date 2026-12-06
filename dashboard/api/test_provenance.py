"""python3 -m unittest test_provenance   (run in dashboard/api; stdlib only)"""
import datetime, hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import provenance as P

ED, ML = "ab" * 32, "cd" * 1952
NOW = datetime.datetime(2026, 12, 6, 3, 0, tzinfo=datetime.timezone.utc)


def w(path, obj):
    with open(path, "w") as f:
        f.write(json.dumps(obj))


class T(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.tp, self.cd, self.md = (os.path.join(d, x) for x in ("pub", "cmd", "models"))
        for p in (self.tp, self.cd, self.md):
            os.makedirs(p)
        w(os.path.join(self.tp, "root.pub.json"), {"key_id": "root0000", "entry": {"status": "active", "ed25519": ED, "mldsa65": ML}})
        w(os.path.join(self.tp, "policy.json"), {"policy": {"version": 1, "allowed_algs": ["Ed25519+ML-DSA-65"], "require_hybrid": True,
            "keys": {"sig11111": {"status": "active", "ed25519": ED, "mldsa65": ML}}},
            "signature": {"v": 2, "alg": "Ed25519+ML-DSA-65", "key_id": "root0000", "sha256": "ef" * 32, "ed25519": "11" * 64, "mldsa65": "22" * 100}})
        w(os.path.join(self.cd, "command_trust.json"), {
            "key-1": {"ed25519": ED, "not_after": "2026-11-26T17:14:38Z"},
            "key-2": {"ed25519": ED, "ml-dsa-65": ML},
            "key-3": {"ed25519": ED, "revoked": True}})
        w(os.path.join(self.cd, "command_trust.anchor.json"), {"ed25519": ED, "mldsa65": ML})
        open(os.path.join(self.cd, "command_trust.json.trust.sig"), "w").write("x")
        self.blob = b"model-bytes"
        open(os.path.join(self.md, "m_v2.onnx"), "wb").write(self.blob)
        for suffix in (".sig", ".hybrid.sig"):
            open(os.path.join(self.md, "m_v2.onnx" + suffix), "w").write("x")

    def ov(self):
        return P.overview(self.tp, self.cd, self.md, NOW)

    def test_reads_public_records_and_never_returns_keys(self):
        o = self.ov()
        text = json.dumps(o)
        self.assertNotIn(ED, text); self.assertNotIn(ML, text)
        self.assertTrue(o["available"])
        self.assertEqual(o["root"], {"key_id": "root0000", "status": "active", "algorithms": ["Ed25519", "ML-DSA-65"]})
        self.assertEqual(o["policy"]["signed_by"], "root0000")
        self.assertEqual(o["policy"]["signers"], [{"key_id": "sig11111", "status": "active", "algorithms": ["Ed25519", "ML-DSA-65"]}])
        self.assertEqual(o["policy"]["signature_parts"], {"ed25519": True, "ml_dsa_65": True})
        self.assertEqual(o["policy"]["digest"], "ef" * 8)

    def test_models_show_hash_and_which_signatures_exist(self):
        m = self.ov()["models"][0]
        self.assertEqual(m["sha256"], hashlib.sha256(self.blob).hexdigest()[:16])
        self.assertEqual(m["signatures"], {"ed25519": True, "hybrid": True, "trust": False})
        self.assertEqual(m["size"], len(self.blob))

    def test_command_signer_states(self):
        c = self.ov()["command"]
        self.assertEqual({s["signer"]: s["state"] for s in c["signers"]}, {"key-1": "expired", "key-2": "valid", "key-3": "revoked"})
        self.assertEqual([s["algorithms"] for s in c["signers"] if s["signer"] == "key-2"], [["Ed25519", "ML-DSA-65"]])
        self.assertTrue(c["trust_file_signed"])
        self.assertEqual(c["anchor"], {"present": True, "algorithms": ["Ed25519", "ML-DSA-65"]})

    def test_state_rules(self):
        self.assertEqual(P.signer_state({"not_before": "2027-01-01T00:00:00Z"}, NOW), "not_yet_valid")
        self.assertEqual(P.signer_state({"not_before": "2027-01-01T00:00:00Z", "not_after": "2026-01-01T00:00:00Z"}, NOW), "bad_window")
        self.assertEqual(P.signer_state({"not_after": "garbage"}, NOW), "bad_window")
        self.assertEqual(P.signer_state({"not_after": "2026-12-06T03:00:00Z"}, NOW), "expired")
        self.assertEqual(P.signer_state({}, NOW), "valid")

    def test_nothing_readable_says_so(self):
        o = P.overview("/nonexistent/a", "/nonexistent/b", "/nonexistent/c", NOW)
        self.assertFalse(o["available"]); self.assertTrue(o["note"])
        self.assertIsNone(o["root"]); self.assertIsNone(o["models"]); self.assertIsNone(o["command"])

    def test_states_that_the_transport_is_not_proven_live(self):
        t = " ".join(self.ov()["transport"]["items"])
        self.assertIn("has not been proven", t)

    def test_fl_models_read_through_pg_without_signature_bytes(self):
        import datetime as dt
        rows = [{"model_version": 2, "signer": "ghost-fl-model-key-2", "sig_chars": 6746, "params": "d0b40e2bbf537218", "round_id": 2,
                 "created_at": dt.datetime(2026, 11, 23, 5, 5, 18, tzinfo=dt.timezone.utc)},
                {"model_version": 1, "signer": "old", "sig_chars": 128, "params": "2edc79b6a17d86be", "round_id": None,
                 "created_at": dt.datetime(2026, 11, 23, 5, 4, 27, tzinfo=dt.timezone.utc)}]

        class C:
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def execute(s, sql): return s
            def fetchall(s): return rows
        out = P.read_fl_models(lambda: C())
        self.assertEqual([m["version"] for m in out], [2, 1])
        self.assertEqual([m["hybrid_by_length"] for m in out], [True, False])
        self.assertEqual(out[0]["created_at"], "2026-11-23T05:05:18+00:00")
        self.assertNotIn("signature", P.FL_SQL.lower().replace("length(signature)", ""))

    def test_fl_models_unreadable_is_none_and_overview_carries_them(self):
        def broken():
            raise RuntimeError("down")
        self.assertIsNone(P.read_fl_models(broken))
        self.assertIsNone(P.read_fl_models(None))
        self.assertEqual(P.overview(self.tp, self.cd, self.md, NOW, fl_models=[])["fl_models"], [])


if __name__ == "__main__":
    unittest.main()
