import json, os, tempfile, unittest
import mesh_auth as M


class T(unittest.TestCase):
    def keys(self):
        return {"dep-a": M.token_hash("token-a"), "dep-b": M.token_hash("token-b")}

    def test_each_token_speaks_only_for_its_own_deployment(self):
        k = self.keys()
        self.assertEqual(M.authorize("dep-a", "token-a", k), (True, "ok"))
        self.assertEqual(M.authorize("dep-a", "token-b", k), (False, "bad_key"))       # b cannot confirm as a
        self.assertEqual(M.authorize("dep-b", "token-a", k), (False, "bad_key"))
        self.assertEqual(M.authorize("dep-c", "token-a", k), (False, "unknown_deployment"))
        self.assertEqual(M.authorize("dep-a", "", k), (False, "missing_key"))

    def test_unnamed_deployments_are_always_refused(self):
        for n in ("", "unknown", "unknown-deployment", "  "):
            self.assertEqual(M.authorize(n, "x", self.keys())[1], "unnamed_deployment")
            self.assertFalse(M.authorize(n, "x", None)[0])

    def test_no_keys_configured(self):
        self.assertEqual(M.authorize("dep-a", "", None), (True, "unauthenticated_mode"))     # lab behaviour, logged by the server
        self.assertEqual(M.authorize("dep-a", "", None, require_keys=True), (False, "no_keys_configured"))

    def test_key_file_is_validated_and_fails_closed(self):
        d = tempfile.mkdtemp()
        good = os.path.join(d, "g.json"); json.dump(self.keys(), open(good, "w"))
        self.assertEqual(set(M.load_keys(good)), {"dep-a", "dep-b"})
        self.assertIsNone(M.load_keys(""))
        for name, content in (("bad.json", "{not json"), ("short.json", json.dumps({"a": "abc"})), ("list.json", "[]")):
            p = os.path.join(d, name); open(p, "w").write(content)
            with self.assertRaises(ValueError):
                M.load_keys(p)
        with self.assertRaises(ValueError):
            M.load_keys(os.path.join(d, "missing.json"))


if __name__ == "__main__":
    unittest.main()
