"""WI-ML-01. Run: python -m unittest model_pipeline.test_signing_guard"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from model_pipeline.signing_guard import check, SigningRefused


class Guard(unittest.TestCase):
    def test_real_data_is_always_allowed(self):
        for prof in ("dev", "production", "pilot"):
            check("real", False, prof)

    def test_synthetic_or_unknown_is_refused_without_the_flag(self):
        for src in ("synthetic", "unknown"):
            with self.assertRaises(SigningRefused):
                check(src, False, "dev")

    def test_the_flag_works_only_outside_production_profiles(self):
        check("synthetic", True, "dev")
        for prof in ("production", "pilot", "pilot-single-node", "PRODUCTION"):
            with self.assertRaises(SigningRefused):
                check("synthetic", True, prof)

    def test_profile_comes_from_the_environment(self):
        os.environ["GHOST_PROFILE"] = "production"
        try:
            with self.assertRaises(SigningRefused):
                check("synthetic", True)
        finally:
            os.environ.pop("GHOST_PROFILE")


if __name__ == "__main__":
    unittest.main()
