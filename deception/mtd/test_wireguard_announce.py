import json, os, tempfile, unittest
import wireguard_announce as W

SECRET = b"s" * 40

class T(unittest.TestCase):
    def mk(self, **kw):
        m = W.MTDAnnouncement("a1", "banner", "IIS", "nginx", **kw)
        return {"msg": m.to_dict(), "sig": m.sign(SECRET), "version": "2.0"}

    def test_import_needs_no_secret_but_use_does(self):
        os.environ.pop("GHOST_MTD_SECRET_FILE", None)
        with self.assertRaises(RuntimeError): W.get_announcer()

    def test_secret_has_no_default(self):
        os.environ.pop("GHOST_MTD_SECRET_FILE", None)
        with self.assertRaises(RuntimeError): W.load_secret()
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"short"); f.flush()
            with self.assertRaises(RuntimeError): W.load_secret(f.name)
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"x" * 40 + b"\n"); f.flush()
            self.assertEqual(W.load_secret(f.name), b"x" * 40)

    def test_announcer_refuses_to_start_without_secret(self):
        os.environ.pop("GHOST_MTD_SECRET_FILE", None)
        with self.assertRaises(RuntimeError): W.WireGuardAnnouncer()

    def test_roundtrip_and_json_wire_format(self):
        v = W.AnnouncementVerifier(SECRET)
        out = v.verify(json.dumps(self.mk()).encode())
        self.assertEqual(out["new_value"], "nginx")

    def test_tampered_message_rejected(self):
        p = self.mk(); p["msg"]["new_value"] = "evil"
        self.assertIsNone(W.AnnouncementVerifier(SECRET).verify(json.dumps(p)))

    def test_wrong_secret_rejected(self):
        self.assertIsNone(W.AnnouncementVerifier(b"o" * 40).verify(json.dumps(self.mk())))

    def test_replay_rejected(self):
        v = W.AnnouncementVerifier(SECRET); raw = json.dumps(self.mk())
        self.assertIsNotNone(v.verify(raw)); self.assertIsNone(v.verify(raw))

    def test_stale_and_future_rejected(self):
        now = [1000.0]
        v = W.AnnouncementVerifier(SECRET, max_age=30, clock=lambda: now[0])
        self.assertIsNone(v.verify(json.dumps(self.mk(timestamp=900.0))))
        self.assertIsNone(v.verify(json.dumps(self.mk(timestamp=1100.0))))
        self.assertIsNotNone(v.verify(json.dumps(self.mk(timestamp=990.0))))

    def test_garbage_rejected(self):
        v = W.AnnouncementVerifier(SECRET)
        for raw in (b"", b"not json", b"{}", b'{"msg": {}, "sig": "x"}', b"[1,2]"):
            self.assertIsNone(v.verify(raw))

    def test_peer_parser(self):
        txt = "AAAA=\t10.9.0.2/32\nBBBB=\t10.9.0.3/32 fd00::3/128\nCCCC=\t(none)\nDDDD=\t10.9.0.0/24\n"
        self.assertEqual(W.parse_peer_addresses(txt), ["10.9.0.2", "10.9.0.3"])

    def test_local_only_mode_sends_nothing(self):
        a = W.WireGuardAnnouncer(secret=SECRET, interface="no-such-iface-xyz")
        self.assertEqual(a.announce("a1", "banner", "x", "y"), 0)

if __name__ == "__main__":
    unittest.main()
