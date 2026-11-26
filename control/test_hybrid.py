"""Hybrid (Ed25519 + ML-DSA-65) command signatures: round trip, downgrade, tampering, revocation, unchanged plain path."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import signing


def flip(sig_hex, idx):
    b = bytearray(bytes.fromhex(sig_hex))
    b[idx] ^= 1
    return b.hex()


class Hybrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ed_priv, cls.ed_pub = signing.generate_keypair()
        cls.pq_sk, cls.pq_pk = signing.generate_mldsa_keypair()
        cls.env = signing.build(command_id="c1", tenant_id="acme", endpoint_id="laptop-7", action_class="ping", parameters={},
                                created_at="2026-01-01T00:00:00Z", not_before="2026-01-01T00:00:00Z",
                                expires_at="2026-01-01T00:15:00Z", policy_version=1, actor="t", idempotency_key="i1",
                                verification=["ack"], signer="hy")
        cls.b = cls.env.encode()
        cls.hy = {"hy": {"ed25519": cls.ed_pub, "ml-dsa-65": cls.pq_pk}}
        cls.ed_only = {"hy": {"ed25519": cls.ed_pub}}

    def test_round_trip(self):
        sig = signing.sign(self.env, self.ed_priv, self.pq_sk)
        self.assertEqual(len(sig) // 2, 64 + 3309)
        self.assertIsNotNone(signing.verify(self.b, sig, self.hy))

    def test_ed25519_only_is_a_downgrade_for_a_hybrid_signer(self):
        self.assertIsNone(signing.verify(self.b, signing.sign(self.env, self.ed_priv), self.hy))

    def test_hybrid_signature_refused_for_an_ed25519_only_signer(self):
        self.assertIsNone(signing.verify(self.b, signing.sign(self.env, self.ed_priv, self.pq_sk), self.ed_only))

    def test_each_half_and_the_envelope_are_bound(self):
        sig = signing.sign(self.env, self.ed_priv, self.pq_sk)
        for idx in (0, 63, 64, 1000, 3372):
            self.assertIsNone(signing.verify(self.b, flip(sig, idx), self.hy), idx)
        self.assertIsNone(signing.verify(self.b.replace(b"ping", b"pong"), sig, self.hy))

    def test_revoked_hybrid_signer_refused(self):
        sig = signing.sign(self.env, self.ed_priv, self.pq_sk)
        trust = {"hy": dict(self.hy["hy"], revoked="true")}
        self.assertIsNone(signing.verify(self.b, sig, trust))

    def test_plain_path_unchanged(self):
        sig = signing.sign(self.env, self.ed_priv)
        self.assertEqual(len(sig) // 2, 64)
        self.assertIsNotNone(signing.verify(self.b, sig, self.ed_only))


if __name__ == "__main__":
    unittest.main()
