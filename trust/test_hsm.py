"""HSM-backed sealing against a PKCS#11 token. Needs python-pkcs11 and a token: GHOST_TRUST_HSM_MODULE, GHOST_TRUST_HSM_TOKEN and
GHOST_TRUST_HSM_PIN_FILE (the VM harness ~/tr/kms_test.sh builds a SoftHSM2 token in a throwaway container); without them the token tests are skipped."""
import base64
import json
import os
import shutil
import tempfile
import unittest
import uuid

from trust import cli, hsm, keystore

try:
    import pkcs11  # noqa: F401
    HAVE = all(os.environ.get(k) for k in ("GHOST_TRUST_HSM_MODULE", "GHOST_TRUST_HSM_TOKEN", "GHOST_TRUST_HSM_PIN_FILE"))
except ImportError:
    HAVE = False


class Config(unittest.TestCase):
    def test_missing_settings_are_refused(self):
        with self.assertRaises(hsm.HsmError):
            hsm.Hsm.from_env({})

    def test_a_pin_file_open_to_others_is_refused(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "pin"); open(p, "w").write("1234"); os.chmod(p, 0o644)
            with self.assertRaises(hsm.HsmError):
                hsm.Hsm.from_env({"GHOST_TRUST_HSM_MODULE": "m", "GHOST_TRUST_HSM_TOKEN": "t", "GHOST_TRUST_HSM_PIN_FILE": p})
            os.chmod(p, 0o600)
            self.assertEqual(hsm.Hsm.from_env({"GHOST_TRUST_HSM_MODULE": "m", "GHOST_TRUST_HSM_TOKEN": "t", "GHOST_TRUST_HSM_PIN_FILE": p}).key_label, "ghost-kek")
        finally:
            shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(HAVE, "needs python-pkcs11 and an HSM token")
class HsmSeal(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.saved = {k: os.environ.get(k) for k in ("GHOST_TRUST_HSM_KEY", "GHOST_TRUST_PASS_FILE")}
        os.environ.pop("GHOST_TRUST_PASS_FILE", None)
        os.environ["GHOST_TRUST_HSM_KEY"] = "kek-" + uuid.uuid4().hex[:8]
        self.src = os.path.join(self.d, "k"); open(self.src, "wb").write(b"\x00secret-bytes\xff" * 50)
        self.sealed, self.out = os.path.join(self.d, "k.sealed"), os.path.join(self.d, "k.out")
        self.assertEqual(cli.main(["hsm-init"]), 0)

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.d, ignore_errors=True)

    def _edit(self, fn):
        s = json.load(open(self.sealed)); fn(s)
        os.remove(self.sealed); json.dump(s, open(self.sealed, "w"))

    def test_round_trip_needs_no_passphrase(self):
        self.assertEqual(cli.main(["seal-file", self.src, self.sealed]), 0)
        raw = open(self.sealed, "rb").read()
        self.assertNotIn(b"secret-bytes", raw)
        s = json.loads(raw)
        self.assertEqual((s["kdf"], s["kek"]), ("hsm-pkcs11", os.environ["GHOST_TRUST_HSM_KEY"]))
        self.assertNotIn("salt", s)
        self.assertEqual(cli.main(["unseal-file", self.sealed, self.out]), 0)
        self.assertEqual(open(self.out, "rb").read(), open(self.src, "rb").read())
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.sealed).st_mode & 0o777, 0o600)

    def test_a_second_init_for_the_same_label_is_refused(self):
        self.assertEqual(cli.main(["hsm-init"]), 1)

    def _tamper(self, field):
        cli.main(["seal-file", self.src, self.sealed])
        def f(s):
            raw = bytearray(base64.b64decode(s[field])); raw[3] ^= 1
            s[field] = base64.b64encode(bytes(raw)).decode()
        self._edit(f)
        self.assertEqual(cli.main(["unseal-file", self.sealed, self.out]), 1)
        self.assertFalse(os.path.exists(self.out))

    def test_a_tampered_wrapped_key_is_refused(self):
        self._tamper("wrapped_dek")

    def test_a_tampered_ciphertext_is_refused(self):
        self._tamper("ct")

    def test_a_file_that_names_another_key_is_refused(self):
        cli.main(["seal-file", self.src, self.sealed])
        self._edit(lambda s: s.__setitem__("kek", "no-such-key"))
        self.assertEqual(cli.main(["unseal-file", self.sealed, self.out]), 1)
        self.assertFalse(os.path.exists(self.out))

    def test_passphrase_sealed_files_still_unseal_with_an_hsm_configured(self):
        keystore.save(self.sealed, keystore.seal(b"old-secret", "correct horse battery", "k"))
        os.environ["GHOST_TRUST_PASS_FILE"] = "correct horse battery"
        self.assertEqual(cli.main(["unseal-file", self.sealed, self.out]), 0)
        self.assertEqual(open(self.out, "rb").read(), b"old-secret")

    def test_the_key_cannot_be_read_out_of_the_token(self):
        from pkcs11 import Attribute
        h = hsm.Hsm.from_env()
        with h._session() as s:
            with self.assertRaises(Exception):
                h._kek(s)[Attribute.VALUE]


if __name__ == "__main__":
    unittest.main()
