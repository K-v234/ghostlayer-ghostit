"""python3 lanes/test_deception_relay.py (stdlib only): every relayed alert belongs to the one tenant the relay serves."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deception_relay as R


def raw(**kw):
    return json.dumps(kw).encode()


class StampTests(unittest.TestCase):
    def test_forged_tenant_is_overwritten_and_recorded(self):
        out, why = R.stamp(raw(customer_id="victim", type="canary_hit", score=100, alert=True), "acme")
        a = json.loads(out)
        self.assertIsNone(why)
        self.assertEqual((a["customer_id"], a["relay_claimed_customer_id"], a["relayed_by"]), ("acme", "victim", "deception-relay"))
        self.assertEqual((a["type"], a["score"], a["alert"]), ("canary_hit", 100, True))

    def test_own_tenant_is_not_flagged(self):
        a = json.loads(R.stamp(raw(customer_id="acme", type="x"), "acme")[0])
        self.assertNotIn("relay_claimed_customer_id", a)
        a = json.loads(R.stamp(raw(type="x"), "acme")[0])
        self.assertEqual(a["customer_id"], "acme")

    def test_spoofed_alert_id_cannot_collide_with_a_real_alert(self):
        real = "0123456789abcdef0123"
        a = json.loads(R.stamp(raw(alert_id=real, type="x"), "acme")[0])
        self.assertNotEqual(a["alert_id"], real)
        self.assertTrue(a["alert_id"].startswith("dcp-"))
        b = json.loads(R.stamp(raw(alert_id=real, type="x"), "acme")[0])
        self.assertEqual(a["alert_id"], b["alert_id"])
        c = json.loads(R.stamp(raw(alert_id=real, type="x"), "other")[0])
        self.assertNotEqual(a["alert_id"], c["alert_id"])

    def test_missing_alert_id_gets_a_stable_one(self):
        a = json.loads(R.stamp(raw(type="x", pid=1), "acme")[0])
        b = json.loads(R.stamp(raw(type="x", pid=1), "acme")[0])
        self.assertEqual(a["alert_id"], b["alert_id"])

    def test_bad_input_is_dropped_with_a_reason(self):
        self.assertEqual(R.stamp(b"not json", "acme"), (None, "not_json"))
        self.assertEqual(R.stamp(b"[1,2]", "acme"), (None, "not_object"))
        self.assertEqual(R.stamp(b"\xff\xfe", "acme"), (None, "not_json"))
        self.assertEqual(R.stamp(b"x" * (R.MAX_BYTES + 1), "acme"), (None, "too_large"))
        self.assertEqual(R.stamp(None, "acme"), (None, "too_large"))


class FlowTests(unittest.TestCase):
    def test_dropped_input_is_committed_and_counted(self):
        stats, sent = {}, []
        self.assertTrue(R.handle(b"garbage", "acme", lambda k, v: sent.append(v) or True, stats, [], sleep=lambda s: None))
        self.assertEqual((sent, stats), ([], {"dropped_not_json": 1}))

    def test_relayed_alert_is_keyed_by_tenant(self):
        stats, sent = {}, []
        ok = R.handle(raw(customer_id="victim"), "acme", lambda k, v: sent.append((k, json.loads(v))) or True, stats, [], sleep=lambda s: None)
        self.assertTrue(ok)
        self.assertEqual(sent[0][0], b"acme")
        self.assertEqual(sent[0][1]["customer_id"], "acme")
        self.assertEqual(stats, {"relayed": 1})

    def test_retries_until_the_broker_acknowledges(self):
        calls = []

        def produce(k, v):
            calls.append(1)
            if len(calls) < 3:
                raise RuntimeError("broker down")
            return True
        stats = {}
        self.assertTrue(R.handle(raw(type="x"), "acme", produce, stats, [], sleep=lambda s: None))
        self.assertEqual((len(calls), stats), (3, {"relayed": 1}))

    def test_refused_republish_is_retried_not_committed_early(self):
        calls = []
        stop = []

        def produce(k, v):
            calls.append(1)
            if len(calls) == 2:
                stop.append(1)
            return False
        self.assertFalse(R.handle(raw(type="x"), "acme", produce, {}, stop, sleep=lambda s: None))
        self.assertEqual(len(calls), 2)

    def test_config_is_checked(self):
        R.check_config("acme", "a", "b")
        for t, s, d in (("", "a", "b"), ("bad tenant", "a", "b"), ("acme", "a", "a"), ("acme", "", "b"), ("x" * 65, "a", "b")):
            with self.assertRaises(ValueError):
                R.check_config(t, s, d)


if __name__ == "__main__":
    unittest.main()
