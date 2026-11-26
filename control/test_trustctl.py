"""python -m unittest control.test_trustctl   (pure logic, no database)."""
import json
import os
import tempfile
import unittest

from control import trustctl


class Ctl(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.p = os.path.join(self.d.name, "trust.json")
        json.dump({"k1": {"ed25519": "aa"}, "k2": {"ed25519": "bb"}}, open(self.p, "w"))
        os.chmod(self.p, 0o644)

    def tearDown(self):
        self.d.cleanup()

    def test_revoke_and_expire_edit_only_the_named_signer_and_keep_the_file_mode(self):
        self.assertEqual(trustctl.main(["revoke", "--trust", self.p, "--signer", "k1"]), 0)
        self.assertEqual(trustctl.main(["expire", "--trust", self.p, "--signer", "k2", "--not-after", "2026-12-31T00:00:00Z"]), 0)
        t = json.load(open(self.p))
        self.assertEqual(t["k1"], {"ed25519": "aa", "revoked": "true"})
        self.assertEqual(t["k2"], {"ed25519": "bb", "not_after": "2026-12-31T00:00:00Z"})
        self.assertEqual(os.stat(self.p).st_mode & 0o777, 0o644)

    def test_unknown_signer_and_bad_time_are_refused_and_change_nothing(self):
        before = open(self.p).read()
        with self.assertRaises(SystemExit):
            trustctl.main(["revoke", "--trust", self.p, "--signer", "nobody"])
        with self.assertRaises(SystemExit):
            trustctl.main(["expire", "--trust", self.p, "--signer", "k1", "--not-after", "soon"])
        self.assertEqual(open(self.p).read(), before)

    def test_list_shows_status(self):
        trustctl.main(["revoke", "--trust", self.p, "--signer", "k1"])
        lines = trustctl.describe(json.load(open(self.p)))
        self.assertIn("REVOKED", lines[0])
        self.assertIn("active", lines[1])


if __name__ == "__main__":
    unittest.main()
