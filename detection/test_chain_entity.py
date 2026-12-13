"""Phase 1.1/1.3 regression tests: attack chains are per tenant:machine and survive a checkpoint round trip.
  python -m unittest detection.test_chain_entity -v        (from the repo root)"""
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detection import checkpoint as ck                         # noqa: E402
from detection.chain_tracker import ChainTracker               # noqa: E402


class ChainEntity(unittest.TestCase):
    def test_entities_do_not_share_a_chain(self):
        t = ChainTracker()
        a = t.process("R001", "one", 80, entity="acme:laptop-1")
        b = t.process("R002", "two", 80, entity="globex:laptop-1")
        self.assertIsNot(a, b)
        self.assertEqual(len(t.chains), 2)

    def test_same_entity_extends_its_chain(self):
        t = ChainTracker()
        a = t.process("R001", "one", 80, entity="acme:laptop-1")
        b = t.process("R002", "two", 80, entity="acme:laptop-1")
        self.assertIs(a, b)
        self.assertEqual(len(a.events), 2)

    def test_default_entity_keeps_old_behaviour(self):
        t = ChainTracker()
        a = t.process("R001", "one", 80)
        b = t.process("R002", "two", 80)
        self.assertIs(a, b)

    def test_entity_of(self):
        self.assertEqual(ChainTracker.entity_of({"customer_id": "acme", "machine_id": "m1"}), "acme:m1")
        self.assertEqual(ChainTracker.entity_of({}), "")
        self.assertEqual(ChainTracker.entity_of("x"), "")

    def test_checkpoint_round_trip_keeps_entity(self):
        src = types.SimpleNamespace(chain_tracker=ChainTracker())
        src.chain_tracker.process("R001", "one", 80, entity="acme:laptop-1")
        payload = ck._dump_chains(src)
        dst = types.SimpleNamespace(chain_tracker=ChainTracker())
        import time
        self.assertEqual(ck._restore_chains(dst, payload, 1.0, time.time()), 1)
        self.assertEqual([c.entity for c in dst.chain_tracker.chains.values()], ["acme:laptop-1"])

    def test_old_checkpoint_without_entity_still_loads(self):
        src = types.SimpleNamespace(chain_tracker=ChainTracker())
        src.chain_tracker.process("R001", "one", 80)
        payload = ck._dump_chains(src)
        for c in payload:
            c.pop("entity", None)
        dst = types.SimpleNamespace(chain_tracker=ChainTracker())
        import time
        self.assertEqual(ck._restore_chains(dst, payload, 1.0, time.time()), 1)


if __name__ == "__main__":
    unittest.main()
