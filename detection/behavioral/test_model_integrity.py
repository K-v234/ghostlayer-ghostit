import os, pickle, sys, tempfile, types, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _n, _p in (("detection", "detection"), ("detection.behavioral", "detection/behavioral")):
    if _n not in sys.modules:
        _m = types.ModuleType(_n); _m.__path__ = [os.path.join(ROOT, _p)]; sys.modules[_n] = _m
from detection.behavioral import model_integrity as I
from detection.behavioral import isolation_forest as M


class Plain:
    n_jobs = 1


class Boom:
    def __reduce__(self):
        return (os.system, ("touch %s" % os.environ["PWNED_MARK"],))


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["GHOST_MODEL_HMAC_KEY_FILE"] = os.path.join(self.d, "keys", "k")
        os.environ.pop("GHOST_MODEL_ALLOW_UNSIGNED", None)
        os.environ["PWNED_MARK"] = os.path.join(self.d, "pwned")
        self.old = M.MODEL_PATH
        M.MODEL_PATH = os.path.join(self.d, "m.pkl")

    def tearDown(self):
        M.MODEL_PATH = self.old

    def test_tag_roundtrip_and_tamper(self):
        p = os.path.join(self.d, "x.bin")
        open(p, "wb").write(b"abc")
        self.assertFalse(I.verify(p))              # no tag, no key
        I.sign(p)
        self.assertTrue(I.verify(p))
        self.assertEqual(oct(os.stat(I.key_path()).st_mode & 0o777), "0o600")
        open(p, "ab").write(b"!")
        self.assertFalse(I.verify(p))

    def test_a_dropped_pickle_is_never_unpickled(self):
        pickle.dump(Boom(), open(M.MODEL_PATH, "wb"))     # attacker-written file, no tag
        g = M.GhostIsolationForest()
        self.assertIsNone(g.model)
        self.assertFalse(os.path.exists(os.environ["PWNED_MARK"]))
        # and with a tag from a different key it is also refused
        I.sign(M.MODEL_PATH)
        os.environ["GHOST_MODEL_HMAC_KEY_FILE"] = os.path.join(self.d, "other")
        self.assertFalse(I.allowed_to_load(M.MODEL_PATH))

    def test_own_saved_model_reloads_and_a_swap_is_refused(self):
        g = M.GhostIsolationForest()
        g.model = Plain()
        g._save()
        self.assertTrue(os.path.exists(M.MODEL_PATH + ".hmac"))
        self.assertIsNotNone(M.GhostIsolationForest().model)
        pickle.dump(Boom(), open(M.MODEL_PATH, "wb"))      # swapped after signing
        self.assertIsNone(M.GhostIsolationForest().model)
        self.assertFalse(os.path.exists(os.environ["PWNED_MARK"]))

    def test_unsigned_transition_switch(self):
        open(M.MODEL_PATH, "wb").write(b"x")
        self.assertFalse(I.allowed_to_load(M.MODEL_PATH))
        os.environ["GHOST_MODEL_ALLOW_UNSIGNED"] = "1"
        self.assertTrue(I.allowed_to_load(M.MODEL_PATH))


if __name__ == "__main__":
    unittest.main()
