"""Two customers with a host of the same name must never share an incident (no database needed).
  cd alert-engine && python -m unittest test_correlator_tenant_key -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from correlator import AlertCorrelator
from incidents import RawAlert
from weights import AlertSource, Severity


class FakeStore:
    """The few methods the correlator calls; keeps what was saved."""
    def __init__(self):
        self.alerts, self.incidents = [], {}
    def close_stale(self, hours): return 0
    def save_alert(self, alert, iid): self.alerts.append((alert.alert_id, iid))
    def save_incident(self, inc): self.incidents[inc.incident_id] = inc
    def is_closed(self, iid): return False
    def close_incident(self, iid): pass


def hit(host, customer):
    raw = '{"customer_id": "%s"}' % customer if customer is not None else "{}"
    return RawAlert.create(source=AlertSource.DECEPTION, severity=Severity.CRITICAL, pid=0, host=host, comm="canary",
                           reason="Canary touched: fake .env file with credentials", event_type="detection", raw_json=raw)


class TenantKey(unittest.TestCase):
    def make(self):
        c = AlertCorrelator(FakeStore())
        self.addCleanup(c.stop)
        return c

    def test_same_host_name_in_two_tenants_gives_two_incidents(self):
        c = self.make()
        a, b = c.ingest(hit("laptop-1", "acme")), c.ingest(hit("laptop-1", "other"))
        self.assertIsNotNone(a)
        self.assertIsNotNone(b)
        self.assertNotEqual(a, b)

    def test_same_tenant_same_host_still_merges(self):
        c = self.make()
        self.assertEqual(c.ingest(hit("laptop-1", "acme")), c.ingest(hit("laptop-1", "acme")))

    def test_alert_with_no_customer_does_not_join_a_tenants_incident(self):
        c = self.make()
        self.assertNotEqual(c.ingest(hit("laptop-1", "acme")), c.ingest(hit("laptop-1", None)))


if __name__ == "__main__":
    unittest.main()
