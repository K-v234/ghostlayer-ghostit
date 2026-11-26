"""python3 -m unittest trust.test_pqtrust   (needs: cryptography, dilithium-py). Section 15 'quantum-ready trust': rotation, hybrid
negotiation, downgrade attempt, signature tampering, revoked key; plus policy tampering and sealed key storage."""
import copy, json, os, stat, tempfile, time, unittest

from trust import keystore, pqtrust as t

DATA = b"model-weights-v1" * 100
NOW = 1_800_000_000.0


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.k1, cls.k2, cls.rogue = (t.KeyPair.generate() for _ in range(4))
        cls.root_entry = cls.root.public_entry()

    def policy(self, **kw):
        keys = {self.k1.key_id: self.k1.public_entry()}
        return t.load_policy(t.make_policy(self.root, keys, **kw), self.root_entry)


class Verify(Base):
    def test_hybrid_signature_from_an_active_key_is_accepted(self):
        r = t.verify(DATA, t.sign(DATA, self.k1), self.policy(), NOW)
        self.assertEqual((r["alg"], r["status"], r["key_id"]), (t.HYBRID, "active", self.k1.key_id))

    def test_tampered_data_is_rejected(self):
        with self.assertRaises(t.TrustError) as c: t.verify(DATA + b"x", t.sign(DATA, self.k1), self.policy(), NOW)
        self.assertEqual(c.exception.code, "digest_mismatch")

    def test_tampered_signatures_are_rejected_each_half_alone(self):
        for field in ("ed25519", "mldsa65"):
            b = t.sign(DATA, self.k1); sig = bytearray(bytes.fromhex(b[field])); sig[5] ^= 1; b[field] = bytes(sig).hex()
            with self.assertRaises(t.TrustError) as c: t.verify(DATA, b, self.policy(), NOW)
            self.assertEqual(c.exception.code, "bad_signature", field)

    def test_stripping_the_post_quantum_half_is_a_downgrade_and_refused(self):
        b = t.sign(DATA, self.k1); del b["mldsa65"]; b["alg"] = t.ED_ONLY          # attacker relabels a hybrid bundle as Ed25519-only
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, b, self.policy(), NOW)
        self.assertEqual(c.exception.code, "algorithm_not_allowed")
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, t.sign(DATA, self.k1, t.ED_ONLY), self.policy(), NOW)   # honest Ed25519-only
        self.assertEqual(c.exception.code, "algorithm_not_allowed")

    def test_claiming_hybrid_but_dropping_the_pq_signature_fails(self):
        b = t.sign(DATA, self.k1); del b["mldsa65"]
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, b, self.policy(), NOW)
        self.assertEqual(c.exception.code, "bad_signature")

    def test_unknown_algorithm_and_malformed_bundles_are_rejected(self):
        b = t.sign(DATA, self.k1); b["alg"] = "RSA-2048"
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, b, self.policy(), NOW)
        self.assertEqual(c.exception.code, "unknown_algorithm")
        for bad in (None, {}, {"v": 1}, "x"):
            with self.assertRaises(t.TrustError) as c: t.verify(DATA, bad, self.policy(), NOW)
            self.assertEqual(c.exception.code, "malformed")

    def test_unauthorized_signer_is_rejected_even_with_a_valid_signature(self):
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, t.sign(DATA, self.rogue), self.policy(), NOW)
        self.assertEqual(c.exception.code, "unknown_key")

    def test_a_key_id_swap_does_not_help_the_attacker(self):
        b = t.sign(DATA, self.rogue); b["key_id"] = self.k1.key_id                  # signed by the rogue key, labelled as the trusted one
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, b, self.policy(), NOW)
        self.assertEqual(c.exception.code, "bad_signature")


class Lifecycle(Base):
    def test_rotation_keeps_the_old_key_valid_only_for_the_grace_period(self):
        p1 = self.policy(); old = t.sign(DATA, self.k1)
        p2 = t.rotate(p1, self.k1.key_id, self.k2, NOW, grace_s=3600)
        self.assertEqual(p2["version"], p1["version"] + 1)
        self.assertEqual(t.verify(DATA, t.sign(DATA, self.k2), p2, NOW)["status"], "active")
        self.assertEqual(t.verify(DATA, old, p2, NOW + 60)["status"], "retired")          # inside grace
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, old, p2, NOW + 3601)     # after grace
        self.assertEqual(c.exception.code, "expired_key")

    def test_revoked_key_is_rejected_immediately_even_inside_a_grace_period(self):
        p2 = t.rotate(self.policy(), self.k1.key_id, self.k2, NOW, 3600)
        p3 = t.revoke(p2, self.k1.key_id)
        with self.assertRaises(t.TrustError) as c: t.verify(DATA, t.sign(DATA, self.k1), p3, NOW + 1)
        self.assertEqual(c.exception.code, "revoked_key")
        self.assertEqual(t.verify(DATA, t.sign(DATA, self.k2), p3, NOW + 1)["status"], "active")   # the replacement still works


class Negotiation(Base):
    def test_both_sides_pick_the_hybrid_when_both_allow_it(self):
        self.assertEqual(t.negotiate([t.ED_ONLY, t.HYBRID], self.policy()), t.HYBRID)

    def test_a_peer_offering_only_ed25519_is_refused_not_downgraded(self):
        with self.assertRaises(t.TrustError) as c: t.negotiate([t.ED_ONLY], self.policy())
        self.assertEqual(c.exception.code, "no_common_algorithm")
        with self.assertRaises(t.TrustError) as c: t.negotiate([t.ED_ONLY], self.policy(allowed_algs=(t.HYBRID, t.ED_ONLY)))
        self.assertEqual(c.exception.code, "downgrade_refused")

    def test_unknown_offers_only_is_refused(self):
        with self.assertRaises(t.TrustError): t.negotiate(["RSA-2048", "ML-KEM-512"], self.policy())


class PolicyIntegrity(Base):
    def test_editing_the_policy_to_allow_ed25519_alone_is_detected(self):
        signed = t.make_policy(self.root, {self.k1.key_id: self.k1.public_entry()})
        evil = copy.deepcopy(signed); evil["policy"]["allowed_algs"].append(t.ED_ONLY); evil["policy"]["require_hybrid"] = False
        with self.assertRaises(t.TrustError) as c: t.load_policy(evil, self.root_entry)
        self.assertEqual(c.exception.code, "digest_mismatch")

    def test_a_policy_signed_by_another_root_is_refused(self):
        forged = t.make_policy(self.rogue, {self.rogue.key_id: self.rogue.public_entry()})
        with self.assertRaises(t.TrustError) as c: t.load_policy(forged, self.root_entry)
        self.assertEqual(c.exception.code, "unknown_key")

    def test_adding_a_rogue_key_to_a_signed_policy_is_detected(self):
        signed = t.make_policy(self.root, {self.k1.key_id: self.k1.public_entry()})
        signed["policy"]["keys"][self.rogue.key_id] = self.rogue.public_entry()
        with self.assertRaises(t.TrustError): t.load_policy(signed, self.root_entry)


class Sealed(unittest.TestCase):
    def test_round_trip_and_nothing_readable_on_disk(self):
        kp = t.KeyPair.generate()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.sealed"); sealed = keystore.seal(kp.secret_blob(), "correct horse battery", "root", n=2 ** 10)
            keystore.save(path, sealed)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            raw = open(path, "rb").read()
            self.assertNotIn(kp.mldsa_sk.hex().encode()[:40], raw); self.assertNotIn(kp.ed_seed.hex().encode(), raw)
            back = t.KeyPair.from_secret_blob(keystore.unseal(keystore.load(path), "correct horse battery"))
            self.assertEqual(back.key_id, kp.key_id)
            self.assertEqual(t.verify(DATA, t.sign(DATA, back), t.load_policy(t.make_policy(kp, {kp.key_id: kp.public_entry()}), kp.public_entry()), NOW)["alg"], t.HYBRID)

    def test_wrong_passphrase_tampered_file_and_weak_passphrase_are_refused(self):
        s = keystore.seal(b"secret", "correct horse battery", n=2 ** 10)
        with self.assertRaises(keystore.SealError): keystore.unseal(s, "wrong passphrase!!")
        s2 = dict(s, ct=s["ct"][:-4] + ("AAAA" if not s["ct"].endswith("AAAA") else "BBBB"))
        with self.assertRaises(keystore.SealError): keystore.unseal(s2, "correct horse battery")
        with self.assertRaises(keystore.SealError): keystore.seal(b"x", "short")


if __name__ == "__main__":
    unittest.main()
