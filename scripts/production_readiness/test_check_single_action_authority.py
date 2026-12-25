"""The authority check must catch what it claims to catch (WI-GC-04). Run: python3 scripts/production_readiness/test_check_single_action_authority.py"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_single_action_authority as c


class Finds(unittest.TestCase):
    def f(self, src):
        return c.findings("x.py", src)

    def test_real_signal_flagged_signal_zero_allowed(self):
        self.assertTrue(self.f("import os\nos.kill(1, 9)"))
        self.assertTrue(self.f("import os,signal\nos.kill(1, signal.SIGSTOP)"))
        self.assertFalse(self.f("import os\nos.kill(1, 0)"))

    def test_host_changing_commands_flagged_read_only_allowed(self):
        self.assertTrue(self.f("import subprocess\nsubprocess.run(['systemctl','restart','x'])"))
        self.assertTrue(self.f("import subprocess\nsubprocess.run(['ufw','--force','enable'])"))
        self.assertTrue(self.f("import os\nos.system('pkill -f agent')"))
        self.assertFalse(self.f("import subprocess\nsubprocess.run(['systemctl','is-active','x'])"))
        self.assertFalse(self.f("import subprocess\nsubprocess.run(['ufw','status','numbered'])"))

    def test_the_repo_passes_today(self):
        self.assertEqual(c.main(), 0)


if __name__ == "__main__":
    unittest.main()
