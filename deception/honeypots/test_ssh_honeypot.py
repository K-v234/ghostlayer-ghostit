import os
import socket
import tempfile
import threading
import unittest

import paramiko

from deception.honeypots import ssh_honeypot as H


class Fake:
    def __init__(self):
        self.alerts = []

    def send(self, a):
        self.alerts.append(a)


def _start(fake=None):
    fake = fake or Fake()
    hp = H.SSHHoneypot(port=0, hostkey_path=os.path.join(tempfile.mkdtemp(), "k"), forwarder=fake, host="127.0.0.1")
    threading.Thread(target=hp.serve_forever, daemon=True).start()
    return hp, fake


def _client(port):
    t = paramiko.Transport(("127.0.0.1", port)); t.start_client(timeout=10); return t


class SSH(unittest.TestCase):
    def test_password_is_refused_recorded_and_never_stored(self):
        hp, fake = _start(); t = _client(hp.port)
        with self.assertRaises(paramiko.AuthenticationException):
            t.auth_password("admin", "Sup3rSecret!")
        t.close()
        a = [x for x in fake.alerts if x.hit_method == "ssh_auth_password"][0]
        self.assertEqual(a.extra["password_length"], 12)
        self.assertNotIn("Sup3rSecret", repr([x.__dict__ for x in fake.alerts]))
        self.assertIn("user=admin", a.description)
        self.assertEqual(a.token_type, "honeypot_ssh")

    def test_public_key_is_refused_and_fingerprint_recorded(self):
        hp, fake = _start(); t = _client(hp.port)
        with self.assertRaises(paramiko.AuthenticationException):
            t.auth_publickey("root", paramiko.RSAKey.generate(2048))
        t.close()
        self.assertTrue(any(x.hit_method == "ssh_auth_publickey" and x.extra["fingerprint_md5"] for x in fake.alerts))

    def test_no_channel_is_ever_opened(self):
        hp, fake = _start(); t = _client(hp.port)
        try:
            t.auth_password("root", "x")
        except paramiko.AuthenticationException:
            pass
        with self.assertRaises(Exception):
            t.open_session(timeout=5)
        t.close()

    def test_banner_scan_alone_is_reported(self):
        hp, fake = _start()
        s = socket.create_connection(("127.0.0.1", hp.port)); self.assertTrue(s.recv(64).startswith(b"SSH-2.0-OpenSSH")); s.close()
        for _ in range(50):
            if any(x.hit_method == "ssh_connect" for x in fake.alerts):
                break
            threading.Event().wait(0.1)
        self.assertTrue(any(x.hit_method == "ssh_connect" for x in fake.alerts))

    def test_alert_rate_limit_per_source(self):
        hp, fake = _start()
        for _ in range(H.RATE_MAX + 15):
            hp._report("203.0.113.5", "ssh_connect", "", {})
        self.assertEqual(len(fake.alerts), H.RATE_MAX); self.assertEqual(hp.suppressed, 15)
        hp._report("203.0.113.6", "ssh_connect", "", {}); self.assertEqual(len(fake.alerts), H.RATE_MAX + 1)

    def test_host_key_is_stable_across_restarts(self):
        d = os.path.join(tempfile.mkdtemp(), "k")
        a = H.SSHHoneypot._hostkey(d); b = H.SSHHoneypot._hostkey(d)
        self.assertEqual(a.get_fingerprint(), b.get_fingerprint()); self.assertEqual(os.stat(d).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()


class BannerRotation(unittest.TestCase):
    KEY = "ab" * 16

    def test_off_by_default_and_without_secret(self):
        self.assertEqual(H.banner_for(0, {}), H.BANNER)
        self.assertEqual(H.banner_for(0, {"GHOST_HONEYPOT_BANNER_ROTATE": "1"}), H.BANNER)
        self.assertEqual(H.banner_for(0, {"GHOST_HONEYPOT_BANNER_ROTATE": "1", "GHOST_MTD_SECRET": "abcd"}), H.BANNER)     # too short
        self.assertEqual(H.banner_for(0, {"GHOST_HONEYPOT_BANNER_ROTATE": "1", "GHOST_MTD_SECRET": "zz"}), H.BANNER)       # not hex

    def test_stable_inside_a_period_and_changes_over_time(self):
        e = {"GHOST_HONEYPOT_BANNER_ROTATE": "1", "GHOST_MTD_SECRET": self.KEY}
        self.assertEqual(H.banner_for(1000, e), H.banner_for(1000 + 3600, e))
        seen = {H.banner_for(d * 86400 + 5, e) for d in range(60)}
        self.assertGreater(len(seen), 1); self.assertTrue(seen <= set(H.BANNERS))

    def test_secret_decides_sequence_and_all_banners_are_ssh(self):
        a = {"GHOST_HONEYPOT_BANNER_ROTATE": "1", "GHOST_MTD_SECRET": self.KEY}; b = dict(a, GHOST_MTD_SECRET="cd" * 16)
        self.assertNotEqual([H.banner_for(d * 86400, a) for d in range(30)], [H.banner_for(d * 86400, b) for d in range(30)])
        self.assertTrue(all(x.startswith("SSH-2.0-OpenSSH_") for x in H.BANNERS))
