import os, tempfile, unittest
from trust import cli


class SealFile(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["GHOST_TRUST_PASS_FILE"] = "correct horse battery"
        self.src = os.path.join(self.d, "k"); open(self.src, "wb").write(b"\x00secret-bytes\xff" * 50)

    def tearDown(self):
        os.environ.pop("GHOST_TRUST_PASS_FILE", None)

    def test_round_trip_and_modes(self):
        sealed, out = os.path.join(self.d, "k.sealed"), os.path.join(self.d, "k.out")
        self.assertEqual(cli.main(["seal-file", self.src, sealed]), 0)
        self.assertNotIn(b"secret-bytes", open(sealed, "rb").read())
        self.assertEqual(cli.main(["unseal-file", sealed, out]), 0)
        self.assertEqual(open(out, "rb").read(), open(self.src, "rb").read())
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(sealed).st_mode & 0o777, 0o600)

    def test_wrong_passphrase_and_no_overwrite(self):
        sealed, out = os.path.join(self.d, "k.sealed"), os.path.join(self.d, "k.out")
        cli.main(["seal-file", self.src, sealed])
        os.environ["GHOST_TRUST_PASS_FILE"] = "wrong passphrase here"
        self.assertEqual(cli.main(["unseal-file", sealed, out]), 1)
        self.assertFalse(os.path.exists(out))
        with self.assertRaises(FileExistsError):
            cli.main(["seal-file", self.src, sealed])


if __name__ == "__main__":
    unittest.main()
