"""python3 detection/test_sidestores_base.py   (stdlib; checks the engine's side-store calls use GHOST_SIDESTORES_URL)"""
import os, unittest

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "engine.py")).read()
ROUTES = ("adaptive-thresholds/observe-batch", "cortex/contribute", "temporal-memory/sighting", "behavioral-dna/observe-batch", "behavioral-dna/check")


class T(unittest.TestCase):
    def test_no_side_store_route_is_hardcoded_to_the_main_pipeline(self):
        for r in ROUTES:
            self.assertNotIn("ghostit-sidestores:8000/" + r, SRC, r)

    def test_every_route_goes_through_the_base_constant(self):
        for r in ROUTES:
            self.assertTrue(('_SIDESTORES_BASE + "/' + r) in SRC or ('{_SIDESTORES_BASE}/' + r) in SRC, r)

    def test_constant_reads_the_environment_and_keeps_the_old_default(self):
        self.assertIn('os.environ.get("GHOST_SIDESTORES_URL", "http://ghostit-sidestores:8000")', SRC)


if __name__ == "__main__":
    unittest.main()
