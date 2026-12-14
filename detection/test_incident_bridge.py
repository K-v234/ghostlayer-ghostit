import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import incident_bridge as ib

RW = {"ts": 1700000000000000000, "pid": 4321, "machine_id": "vm-test", "customer_id": "customer-test-001",
      "comm": "detection:C15_EVT_RANSOMWARE", "type": "detection", "alert": True,
      "reasons": ["C15_EVT_RANSOMWARE", "Ransomware pattern: 25 files renamed with a new extension in 10s",
                  "confidence:95", "severity:critical"],
      "file": "python3 (pid 4321) Ransomware pattern: 25 files. Appended extension: .locked. Samples: a, b"}
XF = {"ts": 1700000005000000000, "pid": 77, "machine_id": "vm-test", "customer_id": "customer-test-001",
      "comm": "detection:C20_EXFILTRATION", "type": "detection", "alert": True,
      "reasons": ["C20_EXFILTRATION", "Bulk file access: 60 distinct files in 10s", "confidence:75", "severity:high",
                  "detection_method:deterministic_rule"],
      "file": "cat (pid 77) accessed 60 distinct files rapidly -- possible data staging/exfiltration. Samples: x"}


class Msg:
    def __init__(self, value=None, err=None):
        self._v, self._e = value, err

    def error(self):
        return self._e

    def value(self):
        return self._v


class FakeConsumer:
    def __init__(self, batches):
        self.batches, self.commits = list(batches), 0

    def consume(self, n, t):
        return self.batches.pop(0) if self.batches else []

    def commit(self, asynchronous=False):
        self.commits += 1


def make(calls, clock=None, fail=False):
    def ingest_factory():
        def ingest(f):
            if fail:
                raise RuntimeError("boom")
            calls.append(f)
            return "inc-%d" % len(calls)
        return ingest
    return ib.IncidentBridge(lambda: None, ingest_factory, clock=clock or (lambda: 1000.0))


class T(unittest.TestCase):
    CANARY = {"ts": 1700000009000000000, "pid": 0, "machine_id": "vm-test", "customer_id": "customer-test-001", "comm": "canary",
              "type": "canary_hit", "score": 100, "alert": True, "canary_id": "abf5bda3675175a1",
              "reasons": ["canary_hit:file", "method:file_open", "fake .env file with credentials", "playbook:available"],
              "file": "fake .env file with credentials"}

    def test_canary_hit_becomes_a_critical_deception_alert(self):
        f = ib.fields_from_alert(self.CANARY)
        self.assertEqual((f["source"], f["severity"], f["host"], f["customer_id"], f["rule"]),
                         ("deception", "critical", "vm-test", "customer-test-001", "canary_hit"))
        self.assertIn("fake .env", f["reason"])
        self.assertEqual(json.loads(f["raw_json"])["canary_id"], "abf5bda3675175a1")

    def test_canary_hit_without_a_tenant_is_not_an_incident(self):
        self.assertIsNone(ib.fields_from_alert(dict(self.CANARY, customer_id="")))

    def test_canary_hit_reaches_the_correlator_once_per_window(self):
        calls = []
        b = make(calls)
        for k in range(3):                                   # one file read makes three hits (open, read, close)
            b.handle(json.dumps(dict(self.CANARY, ts=self.CANARY["ts"] + k)))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["source"], "deception")

    def test_ransomware_fields(self):
        f = ib.fields_from_alert(RW)
        self.assertEqual((f["source"], f["severity"], f["comm"], f["host"], f["pid"]),
                         ("c15_ransomware", "critical", "python3", "vm-test", 4321))
        self.assertTrue(f["reason"].startswith("Ransomware pattern"))
        self.assertEqual(json.loads(f["raw_json"])["customer_id"], "customer-test-001")

    def test_exfil_fields(self):
        f = ib.fields_from_alert(XF)
        self.assertEqual((f["source"], f["severity"], f["comm"]), ("behavioral_ai", "high", "cat"))

    def test_other_alerts_ignored(self):
        self.assertIsNone(ib.fields_from_alert({"comm": "detection:R014", "reasons": ["R014"]}))
        self.assertIsNone(ib.fields_from_alert({"comm": "bash"}))
        self.assertIsNone(ib.fields_from_alert("x"))
        self.assertIsNone(ib.fields_from_alert(None))

    def test_dedup_window(self):
        calls, now = [], [1000.0]
        b = make(calls, clock=lambda: now[0])
        self.assertIsNotNone(b.handle(json.dumps(RW)))
        a2 = dict(RW, ts=RW["ts"] + 1)
        now[0] = 1010.0
        self.assertIsNone(b.handle(json.dumps(a2)))
        self.assertEqual(b.stats["dedup"], 1)
        now[0] = 1100.0
        self.assertIsNotNone(b.handle(json.dumps(dict(RW, ts=RW["ts"] + 2))))
        self.assertEqual(len(calls), 2)

    def test_redelivery_not_ingested_twice(self):
        calls = []
        b = make(calls)
        b.handle(json.dumps(RW))
        b.handle(json.dumps(RW))
        self.assertEqual(len(calls), 1)
        self.assertEqual(b.stats["replayed"], 1)

    def test_run_once_filters_and_commits(self):
        calls = []
        b = make(calls)
        c = FakeConsumer([[Msg(err="x"), Msg(b"not json"), Msg(json.dumps({"comm": "detection:R014"}).encode()),
                           Msg(json.dumps(RW).encode()), Msg(json.dumps(XF).encode())]])
        self.assertEqual(b.run_once(c), 4)
        self.assertEqual(len(calls), 2)
        self.assertEqual(c.commits, 1)
        self.assertEqual((b.stats["malformed"], b.stats["kafka_errors"]), (1, 1))

    def test_ingest_error_is_counted_and_batch_commits(self):
        b = make([], fail=True)
        c = FakeConsumer([[Msg(json.dumps(RW).encode())]])
        b.run_once(c)
        self.assertEqual(b.stats["errors"], 1)
        self.assertEqual(c.commits, 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
