"""python -m unittest control.test_verification   (pure logic, no database)."""
import json
import unittest

from control import commands


def env(names):
    return json.dumps({"verification": names})


class Unmet(unittest.TestCase):
    def test_nothing_required_nothing_unmet(self):
        self.assertEqual(commands.unmet_verification(env([]), {"pong": "x"}), [])
        self.assertEqual(commands.unmet_verification("", None), [])
        self.assertEqual(commands.unmet_verification("not json", {}), [])

    def test_each_named_predicate_must_be_proven_by_the_agent(self):
        res = {"verified": {"ack": True, "probe_event_seen": False}}
        self.assertEqual(commands.unmet_verification(env(["ack", "probe_event_seen", "other"]), res), ["probe_event_seen", "other"])
        self.assertEqual(commands.unmet_verification(env(["ack"]), res), [])

    def test_a_result_without_proof_does_not_satisfy_a_contract(self):
        for res in (None, {}, {"verified": None}, {"verified": ["ack"]}, {"verified": {"ack": "yes"}}, {"verified": {"ack": 1}}):
            self.assertEqual(commands.unmet_verification(env(["ack"]), res), ["ack"])


if __name__ == "__main__":
    unittest.main()
