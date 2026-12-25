"""WI-GC-05 unit tests for gcrf/killswitch.py (no database). Run: PYTHONPATH=. python3 gcrf/test_killswitch.py"""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from gcrf import killswitch as k  # noqa: E402


class Switches(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["GCRF_KILL_DIR"] = self.d

    def test_missing_directory_is_the_normal_state(self):
        os.environ["GCRF_KILL_DIR"] = os.path.join(self.d, "absent")
        self.assertEqual(k.blocked("t", "r"), (False, ""))

    def test_each_scope_blocks_only_what_it_names(self):
        open(os.path.join(self.d, "tenant.acme"), "w").close()
        self.assertTrue(k.blocked("acme", "endpoint:acme/e1")[0])
        self.assertFalse(k.blocked("other", "endpoint:other/e1")[0])
        open(os.path.join(self.d, "resource.endpoint_acme_e1"), "w").close()
        self.assertTrue(k.blocked("zzz", "endpoint:acme/e1")[0])
        self.assertFalse(k.blocked("zzz", "endpoint:acme/e2")[0])

    def test_global_blocks_everything(self):
        open(os.path.join(self.d, "all"), "w").close()
        self.assertTrue(k.blocked("a", "b")[0])

    def test_a_file_where_the_directory_should_be_refuses(self):
        p = os.path.join(self.d, "f"); open(p, "w").close()
        os.environ["GCRF_KILL_DIR"] = p
        self.assertTrue(k.blocked("t", "r")[0])

    def test_a_path_traversal_tenant_cannot_dodge_or_hit_another_switch(self):
        open(os.path.join(self.d, "tenant.x"), "w").close()
        self.assertFalse(k.blocked("../x", "r")[0])

if __name__ == "__main__":
    unittest.main()
