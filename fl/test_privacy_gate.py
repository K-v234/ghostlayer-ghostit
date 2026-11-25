import unittest
from fl.service import check_privacy_mode


class PrivacyGate(unittest.TestCase):
    def test_central_allowed(self):
        self.assertEqual(check_privacy_mode("central"), "central")

    def test_none_refused_by_default(self):
        with self.assertRaises(SystemExit):
            check_privacy_mode("none")

    def test_none_needs_explicit_flag(self):
        self.assertEqual(check_privacy_mode("none", allow_none=True), "none")

    def test_unknown_mode_refused(self):
        for m in ("", "off", "CENTRAL", None):
            with self.assertRaises(SystemExit):
                check_privacy_mode(m)


if __name__ == "__main__":
    unittest.main()
