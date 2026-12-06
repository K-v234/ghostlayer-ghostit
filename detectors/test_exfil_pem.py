import unittest
try:
    from detectors.exfiltration_detector import ExfiltrationDetector
except ImportError:
    from exfiltration_detector import ExfiltrationDetector


def _ev(path, pid=1, comm="x"):
    return {"type": "read", "file": path, "comm": comm, "pid": pid, "machine_id": "m"}


class PemTests(unittest.TestCase):
    def test_public_ca_certs_without_directory_are_not_sensitive(self):
        d = ExfiltrationDetector()
        names = ["DigiCert_Trusted_Root_G4.pem", "TLS_ECC_Root_2020.pem", "Turkey_Root_CA.pem", "cacert.pem"] + ["ca%d.pem" % i for i in range(30)]
        out = [d.check_event(_ev(n), now=i * 0.1) for i, n in enumerate(names)]
        self.assertTrue(all(a is None for a in out))

    def test_key_named_pem_files_still_alert(self):
        d = ExfiltrationDetector()
        names = ["server-key.pem", "privkey1.pem", "my_private.pem", "api_secret.pem", "tls.key.pem", "extra_key.pem"]
        out = [d.check_event(_ev(n), now=i * 0.1) for i, n in enumerate(names)]
        alerts = [a for a in out if a]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "critical")


if __name__ == "__main__":
    unittest.main()
