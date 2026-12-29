import json
import os
import tempfile
import unittest

from model_pipeline.gie import win_source_audit as A


def write(rows):
    f = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
    for i, r in enumerate(rows):
        d = {"machine_id": "w1", "ts": 1_800_000_000_000_000_000 + i * 10**9, "event_uuid": "u%d" % i}
        d.update(r)
        f.write(json.dumps(d) + "\n")
    f.close()
    return f.name


class Audit(unittest.TestCase):
    def run_audit(self, rows, **kw):
        p = write(rows)
        self.addCleanup(os.unlink, p)
        return A.audit(p, "w1", **kw)

    def test_undelivered_types_are_reported_as_not_delivered_not_zero_activity(self):
        r = self.run_audit([{"type": "process_exec"}] * 5 + [{"type": "thread_inject"}] * 3)
        self.assertTrue(r["types"]["thread_inject"]["delivered"])
        self.assertFalse(r["types"]["token_elevate"]["delivered"])
        self.assertEqual(r["types"]["token_elevate"]["events"], 0)
        t = A.text(r, "w1")
        self.assertIn("token_elevate", t)
        self.assertIn("NOT DELIVERED", t)

    def test_a_source_is_addable_only_when_every_type_of_it_is_delivered(self):
        r = self.run_audit([{"type": "thread_inject"}] * 3)
        self.assertEqual((r["addable_sources"], r["partial_sources"]), ([], ["inject"]))      # memory_exec never arrived
        r = self.run_audit([{"type": "thread_inject"}] * 3 + [{"type": "memory_exec"}] * 3 + [{"type": "token_elevate"}] * 3)
        self.assertEqual((r["addable_sources"], r["partial_sources"]), (["elevate", "inject"], []))

    def test_stray_events_below_the_minimum_prove_nothing(self):
        r = self.run_audit([{"type": "service_install"}] * 2)
        self.assertFalse(r["types"]["service_install"]["delivered"])
        r = self.run_audit([{"type": "service_install"}] * 2, min_events=2)
        self.assertTrue(r["types"]["service_install"]["delivered"])

    def test_other_hosts_and_unknown_types_are_handled(self):
        r = self.run_audit([{"type": "token_elevate", "machine_id": "other"}] * 9 + [{"type": "registry_set"}] * 2)
        self.assertEqual(r["types"]["token_elevate"]["events"], 0)
        self.assertEqual(r["unknown_types"], {"registry_set": 2})

    def test_coalesced_counts_are_honoured(self):
        r = self.run_audit([{"type": "service_install", "coalesced": 5}])
        self.assertEqual(r["types"]["service_install"]["events"], 5)


if __name__ == "__main__":
    unittest.main()
