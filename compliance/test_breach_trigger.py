"""CMP-04: the breach trigger and the one-pass sender. No database needed: a fake connection and a fake store."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from compliance import breach_trigger as bt  # noqa: E402
from compliance import breach_send  # noqa: E402


class _Row:
    def __init__(self, d): self.d = d
    def fetchone(self): return self.d


class FakeConn:
    def __init__(self, incident): self.incident = incident
    def execute(self, sql, params=()): return _Row(self.incident)


class FakeStore:
    def __init__(self): self.rows = []
    def breach_for_incident(self, conn, incident_id):
        return next((r for r in self.rows if r["incident_id"] == incident_id), None)
    def add_breach(self, conn, r): self.rows.append(r)


def dpo_file(m):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(m, f); f.close()
    return f.name


NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
INC = {"host": "web-1", "severity": "critical", "technique_id": "T1486"}


def env(path, register="1"):
    return {"GHOST_BREACH_REGISTER": register, "GHOST_DPO_MAP": path}


class Trigger(unittest.TestCase):
    def setUp(self):
        self.path = dpo_file({"t1": "dpo@example.com"})
        self.addCleanup(os.unlink, self.path)
        self.store = FakeStore()

    def go(self, verdict="true_positive", inc=INC, tenant="t1", e=None):
        return bt.maybe_register(FakeConn(inc), tenant, "inc-1", verdict, "alice", self.store, e or env(self.path), NOW)

    def test_off_by_default_registers_nothing(self):
        self.assertEqual(self.go(e={"GHOST_DPO_MAP": self.path}), "off")
        self.assertEqual(self.go(e=env(self.path, register="0")), "off")
        self.assertEqual(self.store.rows, [])

    def test_a_true_positive_on_a_critical_incident_registers_one_pending_breach(self):
        r = self.go()
        self.assertTrue(r.startswith("registered:"))
        row = self.store.rows[0]
        self.assertEqual((row["customer_id"], row["dpo_email"], row["severity"], row["notified"]), ("t1", "dpo@example.com", "critical", False))
        self.assertEqual((row["notification_due"] - row["detected_at"]).total_seconds(), 72 * 3600)
        self.assertIn("alice", row["summary"])

    def test_only_a_true_positive_counts(self):
        for v in ("false_positive", "unknown"):
            self.assertEqual(self.go(verdict=v), "verdict is not true_positive")
        self.assertEqual(self.store.rows, [])

    def test_low_and_medium_incidents_are_not_notifiable(self):
        for sev in ("low", "medium", "", None):
            self.go(inc=dict(INC, severity=sev))
        self.assertEqual(self.store.rows, [])
        self.go(inc=dict(INC, severity="HIGH"))
        self.assertEqual(len(self.store.rows), 1)

    def test_no_dpo_address_means_nothing_is_registered(self):
        self.assertEqual(self.go(tenant="other"), "no DPO address for this tenant")
        self.assertEqual(self.store.rows, [])

    def test_the_same_incident_is_registered_once(self):
        self.go()
        self.assertEqual(self.go(), "already registered")
        self.assertEqual(len(self.store.rows), 1)

    def test_a_missing_incident_registers_nothing(self):
        self.assertEqual(self.go(inc=None), "no such incident")

    def test_bad_dpo_files_and_values_are_ignored(self):
        self.assertIsNone(bt.dpo_email_for("t1", {"GHOST_DPO_MAP": "/nonexistent/dpo.json"}))
        for bad in ({"t1": "not-an-address"}, {"t1": "a@b@c"}, {"t1": "x y@z.com"}, ["t1"], {"t1": 5}):
            p = dpo_file(bad); self.addCleanup(os.unlink, p)
            self.assertIsNone(bt.dpo_email_for("t1", {"GHOST_DPO_MAP": p}), bad)
        bad = tempfile.NamedTemporaryFile("w", delete=False); bad.write("{not json"); bad.close(); self.addCleanup(os.unlink, bad.name)
        self.assertIsNone(bt.dpo_email_for("t1", {"GHOST_DPO_MAP": bad.name}))


class FakeNotifier:
    def __init__(self, pending): self.pending, self.checked = pending, 0
    def pending_count(self): return self.pending
    def _check_pending(self): self.checked += 1; self.pending = 0


class Sender(unittest.TestCase):
    def test_off_by_default_sends_nothing_and_reports_the_count(self):
        n = FakeNotifier(3)
        self.assertEqual(breach_send.main({}, lambda: n), 0)
        self.assertEqual(n.checked, 0)

    def test_on_sends_and_a_leftover_fails_the_unit(self):
        n = FakeNotifier(2)
        self.assertEqual(breach_send.main({"GHOST_BREACH_SEND": "1"}, lambda: n), 0)
        self.assertEqual(n.checked, 1)

        class Stuck(FakeNotifier):
            def _check_pending(self): self.checked += 1
        self.assertEqual(breach_send.main({"GHOST_BREACH_SEND": "1"}, lambda: Stuck(1)), 1)


if __name__ == "__main__":
    unittest.main()
