import unittest

import numpy as np
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fl import protocol as P


def _ed():
    k = Ed25519PrivateKey.generate()
    return k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()).hex(), k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


class Hybrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = P.generate_hybrid_keypair()
        cls.ed_priv, cls.ed_pub = _ed()

    def test_round_trip_and_size(self):
        s = P.sign("model statement", self.priv)
        self.assertEqual(len(bytes.fromhex(s)), 64 + 3309)
        self.assertTrue(P.verify_sig("model statement", s, self.pub))
        self.assertFalse(P.verify_sig("another statement", s, self.pub))

    def test_ed25519_only_is_a_downgrade_for_a_hybrid_key(self):
        self.assertFalse(P.verify_sig("m", P.sign("m", self.ed_priv), self.pub))

    def test_hybrid_signature_not_accepted_by_a_plain_key(self):
        ed_priv, ed_pub = self.priv.split(".")[0], self.pub.split(".")[0]
        self.assertFalse(P.verify_sig("m", P.sign("m", self.priv), ed_pub))

    def test_either_half_tampered_is_refused(self):
        b = bytearray(bytes.fromhex(P.sign("m", self.priv)))
        for i in (5, 200):
            c = bytearray(b); c[i] ^= 1
            self.assertFalse(P.verify_sig("m", bytes(c).hex(), self.pub))

    def test_legacy_ed25519_unchanged(self):
        s = P.sign("m", self.ed_priv)
        self.assertEqual(len(bytes.fromhex(s)), 64)
        self.assertTrue(P.verify_sig("m", s, self.ed_pub))

    def test_model_package_with_hybrid_signature(self):
        params, mean, std = np.arange(4.0), np.zeros(2), np.ones(2)
        stmt = P.model_statement(1, params, mean, std, None, 1, "root")
        pkg = {"statement": stmt, "signature": P.sign(stmt, self.priv), "params": params.tolist(), "norm_mean": mean.tolist(), "norm_std": std.tolist()}
        self.assertTrue(P.verify_model(pkg, self.pub))
        pkg["params"][0] = 9.0
        self.assertFalse(P.verify_model(pkg, self.pub))


if __name__ == "__main__":
    unittest.main()
