import unittest

from telemetry import entity as E, linux_adapter as L, windows_adapter as W
from telemetry.availability import Availability as A, Field
from telemetry.conformance import SCENARIOS
from telemetry.record import CanonicalRecord


def rec(pid=10, st=100, ppid=1, pst=50, boot=None):
    def obs(v):
        return Field(A.OBSERVED_ZERO if v == 0 else A.OBSERVED, v)
    f = {"pid": obs(pid), "ppid": obs(ppid)}
    if st is not None:
        f["process_start_time_ns"] = Field(A.OBSERVED, st)
    if pst is not None:
        f["parent_start_time_ns"] = Field(A.OBSERVED, pst)
    if boot:
        f["boot_id"] = Field(A.OBSERVED, boot)
    return CanonicalRecord("exec", {}, f)


class Entity(unittest.TestCase):
    def test_derived_and_stable(self):
        a = E.process_entity_id(rec(), "m1", "b1")
        self.assertIs(a.state, A.DERIVED)
        self.assertTrue(a.value.startswith("pe1-") and len(a.value) == 36)
        self.assertEqual(a.value, E.process_entity_id(rec(), "m1", "b1").value)

    def test_every_input_changes_the_id(self):
        base = E.process_entity_id(rec(), "m1", "b1").value
        for args in ((rec(pid=11), "m1", "b1"), (rec(st=101), "m1", "b1"), (rec(), "m2", "b1"), (rec(), "m1", "b2")):
            self.assertNotEqual(E.process_entity_id(*args).value, base)

    def test_pid_reuse_gives_different_ids(self):
        self.assertNotEqual(E.process_entity_id(rec(pid=7, st=100), "m", "b").value, E.process_entity_id(rec(pid=7, st=900), "m", "b").value)

    def test_field_separator_cannot_collide(self):
        self.assertNotEqual(E.process_entity_id(rec(pid=1, st=23), "m", "b").value, E.process_entity_id(rec(pid=12, st=3), "m", "b").value)

    def test_missing_inputs_are_named_and_never_guessed(self):
        for r, m, b, word in ((rec(st=None), "m", "b", "process_start_time_ns"), (rec(), None, "b", "machine_id"), (rec(), "", "b", "machine_id"),
                              (rec(), "m", None, "boot_id"), (rec(pid=0), "m", "b", "pid")):
            f = E.process_entity_id(r, m, b)
            self.assertIs(f.state, A.MISSING, word)
            self.assertIsNone(f.value)
            self.assertIn(word, f.note)

    def test_boot_id_can_come_from_the_record(self):
        self.assertIs(E.process_entity_id(rec(boot="b9"), "m").state, A.DERIVED)
        self.assertEqual(E.process_entity_id(rec(boot="b9"), "m").value, E.process_entity_id(rec(), "m", "b9").value)

    def test_parent_id_uses_parent_fields(self):
        p = E.process_entity_id(rec(), "m", "b", parent=True)
        self.assertIs(p.state, A.DERIVED)
        self.assertEqual(p.value, E.process_entity_id(rec(pid=1, st=50), "m", "b").value)
        self.assertIs(E.process_entity_id(rec(pst=None), "m", "b", parent=True).state, A.MISSING)

    def test_bool_and_negative_values_refused(self):
        self.assertIs(E.process_entity_id(rec(pid=True), "m", "b").state, A.MISSING)
        self.assertIs(E.process_entity_id(rec(st=-5), "m", "b").state, A.MISSING)

    def test_real_adapters_linux_can_windows_cannot(self):
        _n, ln, wn, _c = SCENARIOS[0]
        self.assertIs(E.process_entity_id(L.adapt(ln), "m", "b").state, A.DERIVED)
        w = E.process_entity_id(W.adapt(wn), "m", "b")
        self.assertIs(w.state, A.MISSING)
        self.assertIn("unsupported", w.note)

    def test_linux_file_event_without_start_time_cannot(self):
        _n, ln, _wn, _c = SCENARIOS[2]
        self.assertIs(E.process_entity_id(L.adapt(ln), "m", "b").state, A.MISSING)


if __name__ == "__main__":
    unittest.main()
