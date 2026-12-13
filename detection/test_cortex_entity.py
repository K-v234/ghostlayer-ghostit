"""python -m unittest detection.test_cortex_entity   (from the repo root): Cortex contributions carry the full event identity."""
import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from detection import engine as E          # noqa: E402


class T(unittest.TestCase):
    def tearDown(self):
        E._CX.event = None

    def test_full_identity_is_sent(self):
        E._CX.event = {"pid": 7, "customer_id": "acme", "machine_id": "vm-test", "boot_id": "b1", "proc_start_ns": 99}
        self.assertEqual(E._cortex_entity_q(7), "&entity=acme%3Avm-test%3Ab1%3A7%3A99")

    def test_two_tenants_same_pid_get_different_keys(self):
        E._CX.event = {"pid": 7, "customer_id": "acme", "machine_id": "m", "boot_id": "b", "proc_start_ns": 1}
        a = E._cortex_entity_q(7)
        E._CX.event = {"pid": 7, "customer_id": "globex", "machine_id": "m", "boot_id": "b", "proc_start_ns": 1}
        self.assertNotEqual(a, E._cortex_entity_q(7))

    def test_no_identity_means_legacy_key(self):
        E._CX.event = {"pid": 7}
        self.assertEqual(E._cortex_entity_q(7), "")
        E._CX.event = None
        self.assertEqual(E._cortex_entity_q(7), "")

    def test_other_pid_never_borrows_the_event_identity(self):
        E._CX.event = {"pid": 7, "customer_id": "acme", "machine_id": "m"}
        self.assertEqual(E._cortex_entity_q(8), "")


if __name__ == "__main__":
    unittest.main()
