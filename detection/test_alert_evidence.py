import json
import os
import tempfile
import unittest

import alert_evidence as AE
import alert_publisher as AP
import finding as F

E = F.Evidence


def fnd(n=1, key="curl -> 10.0.0.0/24"):
    return F.Finding("flow", "v1", "flow", key, 0.0, 15.0, 2.0, "benign_rarity_log10", tuple(E("flow", "%s-%d" % (key, i), event_ids=("e%d" % i,)) for i in range(n)), "r", flag=True)


class Pub:
    def __init__(self):
        self.sent = []

    def __call__(self):
        class P:
            def produce(s, topic, key=None, value=None, on_delivery=None):
                self.sent.append(json.loads(value))

            def poll(s, t=0):
                return 0

            def flush(s, t=0):
                return 0
        return P()


def publisher():
    p = Pub()
    return AP.AlertPublisher(p, "t", os.path.join(tempfile.mkdtemp(), "spool.jsonl")), p


BASE = {"comm": "x", "machine_id": "m", "customer_id": "c", "pid": 1, "source_ts": 5, "file": "f", "severity": "high"}


class Evidence(unittest.TestCase):
    def setUp(self):
        self.old = os.environ.pop("GHOST_ALERT_EVIDENCE", None)
        self.addCleanup(lambda: os.environ.__setitem__("GHOST_ALERT_EVIDENCE", self.old) if self.old is not None else os.environ.pop("GHOST_ALERT_EVIDENCE", None))

    def test_switch_off_is_byte_identical_and_the_internal_key_never_leaks(self):
        a, pa = publisher()
        a.publish(dict(BASE))
        b, pb = publisher()
        b.publish(dict(BASE, _findings=[fnd()]))
        self.assertEqual(pa.sent, pb.sent)
        self.assertNotIn("evidence", pb.sent[0])
        self.assertNotIn("_findings", pb.sent[0])

    def test_switch_on_adds_named_evidence_and_keeps_every_old_field(self):
        os.environ["GHOST_ALERT_EVIDENCE"] = "1"
        a, pa = publisher()
        a.publish(dict(BASE, _findings=[fnd()]))
        got = pa.sent[0]
        for k, v in BASE.items():
            self.assertEqual(got[k], v)
        self.assertEqual(got["evidence"], [{"detector": "flow", "kind": "flow", "name": "curl -> 10.0.0.0/24-0", "event_ids": ["e0"]}])

    def test_old_alert_without_findings_is_unchanged_even_with_the_switch_on(self):
        os.environ["GHOST_ALERT_EVIDENCE"] = "1"
        a, pa = publisher()
        a.publish(dict(BASE))
        self.assertNotIn("evidence", pa.sent[0])

    def test_oversized_evidence_is_truncated_and_counted_not_rejected(self):
        out = AE.attach({}, [fnd(25)])
        self.assertEqual(len(out["evidence"]), AE.MAX_ITEMS)
        self.assertEqual(out["evidence_truncated"], 15)
        big = AE.attach({}, [fnd(3, key="k" * 3000)])
        self.assertLessEqual(len(json.dumps(big["evidence"])), AE.MAX_BYTES)
        self.assertGreater(big["evidence_truncated"], 0)

    def test_invalid_finding_is_skipped_and_counted_never_raised(self):
        bad = fnd()
        object.__setattr__(bad, "evidence", ())
        out = AE.attach({"a": 1}, [bad, fnd()])
        self.assertEqual((out["evidence_skipped"], len(out["evidence"])), (1, 1))
        self.assertEqual(AE.attach({"a": 1}, [bad]), {"a": 1, "evidence_skipped": 1})
        self.assertEqual(AE.attach({"a": 1}, None), {"a": 1})

    def test_publisher_works_when_alert_evidence_is_not_installed(self):
        saved = AP._evidence
        AP._evidence = None
        try:
            os.environ["GHOST_ALERT_EVIDENCE"] = "1"
            a, pa = publisher()
            a.publish(dict(BASE, _findings=[fnd()]))
            self.assertNotIn("_findings", pa.sent[0])
            self.assertNotIn("evidence", pa.sent[0])
        finally:
            AP._evidence = saved


if __name__ == "__main__":
    unittest.main()
