"""python3 -m unittest trust.test_cli : the operator flow end to end, and the model-loader wiring (skipped when inference.signing cannot be imported)."""
import json, os, tempfile, unittest

from trust import cli, pqtrust as t

PW = "correct horse battery"


class Flow(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.f = os.path.join(tempfile.mkdtemp(), "model.onnx"); open(self.f, "wb").write(b"weights" * 1000)
        os.environ.update(GHOST_TRUST_PASS_ROOT=PW, GHOST_TRUST_PASS_SIGNER=PW + "2")
        cli._gen(self.d, "root", "GHOST_TRUST_PASS_ROOT"); cli._gen(self.d, "signer", "GHOST_TRUST_PASS_SIGNER"); cli.cmd_publish(self.d)

    def test_sign_verify_tamper_revoke(self):
        cli.cmd_sign(self.d, self.f); self.assertEqual(cli.cmd_verify(self.d, self.f)["status"], "active")
        open(self.f, "ab").write(b"x")                                      # tampering after signing
        with self.assertRaises(t.TrustError) as c: cli.cmd_verify(self.d, self.f)
        self.assertEqual(c.exception.code, "digest_mismatch")
        open(self.f, "wb").write(b"weights" * 1000); cli.cmd_verify(self.d, self.f)
        kid = json.load(open(os.path.join(self.d, "signer.pub.json")))["key_id"]
        cli.cmd_revoke(self.d, kid)
        with self.assertRaises(t.TrustError) as c: cli.cmd_verify(self.d, self.f)
        self.assertEqual(c.exception.code, "revoked_key")

    def test_edited_policy_file_is_refused(self):
        cli.cmd_sign(self.d, self.f); p = json.load(open(os.path.join(self.d, "policy.json")))
        p["policy"]["allowed_algs"].append("Ed25519"); json.dump(p, open(os.path.join(self.d, "policy.json"), "w"))
        with self.assertRaises(t.TrustError): cli.cmd_verify(self.d, self.f)

    def test_keys_are_never_overwritten_and_files_are_private(self):
        with self.assertRaises(SystemExit): cli._gen(self.d, "signer", "GHOST_TRUST_PASS_SIGNER")
        for n in os.listdir(self.d): self.assertEqual(os.stat(os.path.join(self.d, n)).st_mode & 0o077, 0, n)

    def test_rotation_retires_the_old_signer_for_the_grace_period(self):
        cli.cmd_sign(self.d, self.f); old = json.load(open(os.path.join(self.d, "signer.pub.json")))["key_id"]
        os.rename(os.path.join(self.d, "signer.sealed"), os.path.join(self.d, "signer.old")); os.rename(os.path.join(self.d, "signer.pub.json"), os.path.join(self.d, "signer.old.json"))
        cli._gen(self.d, "signer", "GHOST_TRUST_PASS_SIGNER"); cli.cmd_publish(self.d, grace_s=3600)
        self.assertEqual(cli.cmd_verify(self.d, self.f)["status"], "retired")   # old signature still accepted inside the grace period
        self.assertEqual(_status(self.d, old), "retired")


def _status(d, kid):
    return cli._policy(d)["keys"][kid]["status"]


class Wiring(unittest.TestCase):
    def test_model_loader_enforces_the_policy_when_configured(self):
        try:
            from inference import signing
        except Exception as e:
            self.skipTest("inference.signing not importable here: %s" % e)
        keys = tempfile.mkdtemp(); os.environ["GHOST_MODEL_KEYS_DIR"] = keys; signing.KEYS_DIR = keys
        signing.SIGNING_KEY, signing.VERIFY_KEY = os.path.join(keys, "model_signing.key"), os.path.join(keys, "model_signing.pub")
        signing.generate_signing_keypair()
        m = os.path.join(tempfile.mkdtemp(), "m.onnx"); open(m, "wb").write(b"m" * 5000); signing.sign_model(m)
        os.environ.pop("GHOST_TRUST_DIR", None); self.assertTrue(signing.verify_model(m))      # not configured: unchanged behaviour
        d = tempfile.mkdtemp(); os.environ.update(GHOST_TRUST_PASS_ROOT=PW, GHOST_TRUST_PASS_SIGNER=PW + "2")
        cli._gen(d, "root", "GHOST_TRUST_PASS_ROOT"); cli._gen(d, "signer", "GHOST_TRUST_PASS_SIGNER"); cli.cmd_publish(d)
        os.environ["GHOST_TRUST_DIR"] = d
        try:
            with self.assertRaises(signing.SecurityError): signing.verify_model(m)             # configured but unsigned by the trust layer: refused
            cli.cmd_sign(d, m); self.assertTrue(signing.verify_model(m))
            os.rename(os.path.join(d, "policy.json"), os.path.join(d, "policy.gone"))
            with self.assertRaises(signing.SecurityError): signing.verify_model(m)             # policy missing: fail closed
        finally:
            os.environ.pop("GHOST_TRUST_DIR", None)


if __name__ == "__main__":
    unittest.main()
