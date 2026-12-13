"""python3 -m unittest test_entity_key   (from causal-engine/): Cortex stages use the full entity key they are given."""
import os, sys, types, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import entity_key, correlation, decision

KEY = "acme:vm-test:boot1:7:99"


class T(unittest.TestCase):
    def _stub(self, **mods):
        old = {k: sys.modules.get(k) for k in mods}
        sys.modules.update(mods)
        self.addCleanup(lambda: [sys.modules.pop(k, None) if v is None else sys.modules.__setitem__(k, v) for k, v in old.items()])

    def test_entity_id(self):
        self.assertEqual(entity_key.entity_id(7), "pid:7")
        self.assertEqual(entity_key.entity_id(KEY), KEY)

    def test_decide_uses_the_key_it_is_given(self):
        seen = {}
        class Eng:
            def decide(self, eid, score, pillars, why):
                seen["eid"] = eid
                return {"tier": 0}
        ar = types.ModuleType("autonomous_response"); ar.AutonomousResponseEngine = Eng
        self._stub(autonomous_response=ar)
        decision.decide_and_act(KEY, "p", "r", {"score": 1.0, "pillars": [], "distinct_pillars": 1})
        self.assertEqual(seen["eid"], KEY)
        decision.decide_and_act(7, "p", "r", {"score": 1.0, "pillars": [], "distinct_pillars": 1})
        self.assertEqual(seen["eid"], "pid:7")

    def test_world_model_observes_the_key(self):
        seen = {}
        class WM:
            def observe(self, eid, *a, **k): seen["eid"] = eid
        wm = types.ModuleType("world_model"); wm.WorldModel = WM
        self._stub(world_model=wm)
        correlation.observe_world_model(KEY, "p")
        self.assertEqual(seen["eid"], KEY)


if __name__ == "__main__":
    unittest.main()
