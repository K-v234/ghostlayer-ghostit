import json, unittest
import rotator as R
import wireguard_announce as W

SECRET = b"s" * 40

class T(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.a = W.WireGuardAnnouncer(secret=SECRET, interface="no-such-iface-xyz")
        self.a._wg_available = True
        self.a._send = lambda payload: (self.sent.append(payload), 1)[1]
        self.r = R.MTDRotator()
        W.attach(self.r, self.a)

    def test_rotation_produces_a_verifiable_announcement(self):
        self.r.register_asset("web-1", "service_banner", "Microsoft-IIS/10.0")
        old, new = self.r.rotate_asset("web-1")
        self.assertEqual(len(self.sent), 1)
        m = W.AnnouncementVerifier(SECRET).verify(json.dumps(self.sent[0]))
        self.assertIsNotNone(m)
        self.assertEqual((m["asset_id"], m["asset_type"], m["old_value"], m["new_value"]), ("web-1", "service_banner", old, new))

    def test_each_rotation_is_announced_once_with_its_own_nonce(self):
        self.r.register_asset("h-1", "hostname", "WORKSTATION-100")
        for _ in range(3):
            self.r.rotate_asset("h-1")
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(len({p["msg"]["nonce"] for p in self.sent}), 3)
        v = W.AnnouncementVerifier(SECRET)
        self.assertTrue(all(v.verify(json.dumps(p)) for p in self.sent))

    def test_announcer_failure_does_not_break_the_rotation(self):
        def boom(payload): raise OSError("network down")
        self.a._send = boom
        self.r.register_asset("ip-1", "honeypot_ip", "10.0.0.20")
        res = self.r.rotate_asset("ip-1")
        self.assertIsNotNone(res)
        self.assertNotEqual(res[0], res[1])

    def test_unknown_asset_announces_nothing(self):
        self.assertIsNone(self.r.rotate_asset("nope"))
        self.assertEqual(self.sent, [])

if __name__ == "__main__":
    unittest.main()
