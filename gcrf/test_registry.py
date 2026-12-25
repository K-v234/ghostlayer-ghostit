"""WI-GC-01/02: nothing is advertised that cannot run, and no shipped capsule can select a placeholder action.
No database needed. Run: PYTHONPATH=. python3 gcrf/test_registry.py"""
import glob, json, os, sys, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from gcrf.registry import ActionSpec, ActionRegistry, REGISTRY, PLANNED  # noqa: E402
from gcrf.adapters import ConsumerLagAdapter  # noqa: E402


class Registry(unittest.TestCase):
    def test_an_incomplete_spec_cannot_be_registered(self):
        r = ActionRegistry()
        for kw in ({"executor": ""}, {"required_preconditions": frozenset()}, {"rollback": ""}, {"test_ref": ""}):
            base = dict(component="c", action="a", executor="x", required_preconditions=frozenset({"p"}), rollback="r", test_ref="t")
            base.update(kw)
            with self.assertRaises(ValueError):
                r.register(ActionSpec(**base))

    def test_planned_actions_are_not_registered_and_not_advertised(self):
        for (comp, act) in PLANNED:
            self.assertIsNone(REGISTRY.spec(comp, act), "%s/%s is planned but registered" % (comp, act))
        a = ConsumerLagAdapter(probe=None, group="g", topic="t")
        self.assertEqual(a.supported_actions(), set(), "the consumer adapter must advertise nothing until an executor exists")

    def test_every_registered_test_file_exists(self):
        for (comp, act), s in REGISTRY.all().items():
            self.assertTrue(os.path.exists(os.path.join(ROOT, s.test_ref)), "%s/%s names a missing test %s" % (comp, act, s.test_ref))

    def test_shipped_capsules_name_only_registered_actions_or_documented_planned_ones(self):
        """A capsule that names an unregistered action is allowed to exist only if it is in PLANNED (it will never be selected)."""
        for f in glob.glob(os.path.join(ROOT, "gcrf", "capsules", "*.json")):
            if f.endswith(".signed.json"):
                continue
            with open(f) as fh:
                m = json.load(fh)
            comp = m["scope"]["component"]
            for a in m["actions"]:
                spec = REGISTRY.spec(comp, a["type"])
                if spec is None:
                    self.assertIn((comp, a["type"]), PLANNED, "%s names %s/%s, which is neither registered nor listed as planned" % (f, comp, a["type"]))
                else:
                    missing = set(spec.required_preconditions) - set(m["preconditions"])
                    self.assertFalse(missing, "%s uses %s without the preconditions %s" % (f, a["type"], sorted(missing)))
                    self.assertGreaterEqual(m.get("min_independent_witnesses", 0), 2, f)


if __name__ == "__main__":
    unittest.main()
