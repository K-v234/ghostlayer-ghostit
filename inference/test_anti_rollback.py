"""WI-ML-02: the highest accepted model version survives, a downgrade is refused, a corrupt state file is not a reset.
Run: PYTHONPATH=. python3 inference/test_anti_rollback.py"""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from inference import signing as S


class AntiRollback(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state = os.path.join(self.d, "state.json")
        os.environ["GHOST_MODEL_STATE"] = self.state
        os.environ.pop("GHOST_PROFILE", None)
        self.m = os.path.join(self.d, "m.onnx")

    def test_upgrade_accepted_downgrade_and_unversioned_refused(self):
        S._anti_rollback(self.m, {"model_version": 2})
        S._anti_rollback(self.m, {"model_version": 3})
        with self.assertRaises(S.SecurityError):
            S._anti_rollback(self.m, {"model_version": 2})
        with self.assertRaises(S.SecurityError):
            S._anti_rollback(self.m, {})

    def test_state_survives_a_new_process_view(self):
        S._anti_rollback(self.m, {"model_version": 5})
        with open(self.state) as f:                      # what a recreated container would read from the persistent path
            self.assertIn("5", f.read())
        with self.assertRaises(S.SecurityError):
            S._anti_rollback(self.m, {"model_version": 4})

    def test_corrupt_state_is_refused_not_reset(self):
        open(self.state, "w").write("{not json")
        with self.assertRaises(S.SecurityError):
            S._anti_rollback(self.m, {"model_version": 1})

    def test_unwritable_state_fails_closed_in_production_only(self):
        os.environ["GHOST_MODEL_STATE"] = os.path.join(self.d, "no_such_dir", "state.json")
        S._anti_rollback(self.m, {"model_version": 1})                  # dev: warns
        os.environ["GHOST_PROFILE"] = "production"
        try:
            with self.assertRaises(S.SecurityError):
                S._anti_rollback(self.m, {"model_version": 2})
        finally:
            os.environ.pop("GHOST_PROFILE")

    def test_models_without_a_version_are_unaffected(self):
        S._anti_rollback(self.m, {})


if __name__ == "__main__":
    unittest.main()
