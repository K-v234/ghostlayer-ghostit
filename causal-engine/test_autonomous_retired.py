"""The retired causal-engine action path must never act, whatever the environment says (13 Dec 2026).
It used to share GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED with GCRF; arming GCRF would have armed SIGSTOP and host repairs here."""
import importlib
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


class RetiredActionPath(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED": "true", "GCRF_ACTIONS_ENABLED": "true",
                                               "RESPONSE_DB_PATH": os.path.join(self.tmp, "ar.duckdb")})
        self.env.start()
        import autonomous_response
        self.m = importlib.reload(autonomous_response)

    def tearDown(self):
        self.env.stop()

    def test_switch_is_hard_off_even_when_both_env_switches_say_true(self):
        self.assertIs(self.m.ACTIONS_ENABLED, False)

    def test_execute_action_never_signals_and_never_runs_host_repairs(self):
        eng = self.m.AutonomousResponseEngine(db_path=os.path.join(self.tmp, "a.duckdb"))
        with mock.patch("os.kill") as kill, mock.patch("subprocess.run") as run:
            for tier in self.m.RESPONSE_LADDER:
                eng._execute_action("pid:4242", tier)
        kill.assert_not_called()
        run.assert_not_called()

    def test_high_score_decision_is_only_simulated(self):
        eng = self.m.AutonomousResponseEngine(db_path=os.path.join(self.tmp, "b.duckdb"))
        with mock.patch("os.kill") as kill, mock.patch("subprocess.run") as run:
            r = eng.decide("pid:4242", 99.0, ["C15_ransomware", "C9_memory_exploit"], "test")
        self.assertEqual(r["decision"], "action_simulated")
        self.assertIs(r["actions_enabled"], False)
        kill.assert_not_called()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
