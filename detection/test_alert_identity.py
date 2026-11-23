import unittest
from alert_identity import IdentityIndex

raw = lambda pid, ppid, mach, cust="acme": {"pid": pid, "ppid": ppid, "machine_id": mach, "customer_id": cust}


class T(unittest.TestCase):
    def test_alert_takes_machine_and_tenant_of_its_process(self):
        i = IdentityIndex(); i.observe([raw(300, 200, "vm1")], now=100)
        a = {"pid": 300, "ppid": 200, "type": "detection"}
        self.assertEqual(i.stamp([a], now=110), 1)
        self.assertEqual((a["machine_id"], a["customer_id"]), ("vm1", "acme"))

    def test_existing_fields_are_never_overwritten(self):
        i = IdentityIndex(); i.observe([raw(300, 200, "vm1", "acme")], now=100)
        a = {"pid": 300, "ppid": 200, "machine_id": "other-vm", "customer_id": "other-tenant"}
        self.assertEqual(i.stamp([a], now=101), 0)
        self.assertEqual((a["machine_id"], a["customer_id"]), ("other-vm", "other-tenant"))
        b = {"pid": 300, "ppid": 200, "customer_id": "keep"}; i.stamp([b], now=101)
        self.assertEqual((b["machine_id"], b["customer_id"]), ("vm1", "keep"))                  # only the missing field is filled

    def test_two_machines_with_the_same_pid_pair_is_ambiguous_and_never_guessed(self):
        i = IdentityIndex(); i.observe([raw(300, 200, "vm1"), raw(300, 200, "vm2")], now=100)
        a = {"pid": 300, "ppid": 200}; self.assertEqual(i.stamp([a], now=101), 0); self.assertNotIn("machine_id", a)
        i.observe([raw(300, 200, "vm1")], now=102)                                               # stays ambiguous afterwards
        self.assertEqual(i.stamp([a], now=103), 0)

    def test_same_machine_two_tenants_is_ambiguous(self):
        i = IdentityIndex(); i.observe([raw(7, 1, "vm1", "acme"), raw(7, 1, "vm1", "other")], now=1)
        self.assertEqual(i.stamp([{"pid": 7, "ppid": 1}], now=2), 0)

    def test_unknown_process_and_stale_memory_are_left_alone(self):
        i = IdentityIndex(max_age_s=60); i.observe([raw(300, 200, "vm1")], now=100)
        self.assertEqual(i.stamp([{"pid": 999, "ppid": 1}], now=101), 0)
        self.assertEqual(i.stamp([{"pid": 300, "ppid": 200}], now=161), 0)                       # older than max age: a reused pid must not inherit it

    def test_a_reused_pid_after_the_age_window_replaces_the_old_machine(self):
        i = IdentityIndex(max_age_s=60); i.observe([raw(300, 200, "vm1")], now=100); i.observe([raw(300, 200, "vm2")], now=500)
        a = {"pid": 300, "ppid": 200}; i.stamp([a], now=501); self.assertEqual(a["machine_id"], "vm2")

    def test_events_without_a_machine_are_not_remembered_and_memory_is_bounded(self):
        i = IdentityIndex(size=3); i.observe([{"pid": 1, "ppid": 0, "customer_id": "acme"}], now=1)
        self.assertEqual(i.stamp([{"pid": 1, "ppid": 0}], now=2), 0)
        i.observe([raw(p, 0, "vm1") for p in range(10, 20)], now=3)
        self.assertLessEqual(len(i._m), 3)

if __name__ == "__main__":
    unittest.main()
