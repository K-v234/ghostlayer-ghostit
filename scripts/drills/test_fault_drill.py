import os, sys, tempfile, unittest, types
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fault_drill as F


class Rec:
    def __init__(self, rc=0): self.calls, self.rc = [], rc
    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        rc = self.rc if "stop" in cmd else 0
        return types.SimpleNamespace(returncode=rc, stderr="boom", stdout="")


class T(unittest.TestCase):
    def setUp(self):
        F.ART = tempfile.mkdtemp()

    def test_live_project_and_unprefixed_names_are_refused_before_any_command(self):
        for p in (F.LIVE, "prod", "ghostlayer-ghostit-2"):
            r = Rec()
            with self.assertRaises(F.Refused):
                F.run("broker-down", p, True, runner=r, sleep=lambda s: None)
            self.assertEqual(r.calls, [])

    def test_needs_the_explicit_flag(self):
        with self.assertRaises(F.Refused):
            F.run("broker-down", "drill-a", False, runner=Rec(), sleep=lambda s: None)

    def test_inject_wait_restore_and_evidence(self):
        r = Rec()
        ev = F.run("postgres-down", "drill-a", True, runner=r, sleep=lambda s: None)
        self.assertEqual([c[-2:] for c in r.calls], [["stop", "postgres"], ["start", "postgres"]])
        self.assertTrue(os.path.exists(os.path.join(F.ART, "postgres-down.json")))

    def test_restore_runs_even_when_inject_fails(self):
        r = Rec(rc=1)
        with self.assertRaises(RuntimeError):
            F.run("clickhouse-down", "drill-a", True, runner=r, sleep=lambda s: None)
        self.assertEqual(r.calls[-1][-2:], ["start", "clickhouse"])

    def test_manual_scenarios_are_not_automated_and_every_scenario_has_an_expectation(self):
        with self.assertRaises(F.Refused):
            F.run("disk-full", "drill-a", True, runner=Rec(), sleep=lambda s: None)
        for n, s in F.SCENARIOS.items():
            self.assertTrue(s["expect"], n)
            self.assertTrue(s.get("manual") or (s["inject"] and s["restore"]), n)


if __name__ == "__main__":
    unittest.main()
