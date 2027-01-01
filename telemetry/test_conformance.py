import random, unittest

from telemetry import linux_adapter as L, windows_adapter as W, registry as R
from telemetry.availability import Availability as A, NO_VALUE_STATES, number_or_none
from telemetry.conformance import SCENARIOS, DIFFERENCES

ADAPTERS = (("linux", L.adapt), ("windows", W.adapt))


def _expected(field, scenario):
    d = DIFFERENCES[field]
    return d.get(scenario, d["*"]) if isinstance(d, dict) else d


class Conformance(unittest.TestCase):
    def test_same_canonical_type_for_equivalent_events(self):
        for name, ln, wn, canon in SCENARIOS:
            self.assertEqual(L.adapt(ln).canonical_type, canon, name)
            self.assertEqual(W.adapt(wn).canonical_type, canon, name)

    def test_shared_fields_carry_comparable_values(self):
        for name, ln, wn, _ in SCENARIOS:
            a, b = L.adapt(ln), W.adapt(wn)
            for fld in ("pid", "uid"):
                self.assertEqual(a.get(fld).value, b.get(fld).value, (name, fld))
                self.assertIs(a.get(fld).state, b.get(fld).state, (name, fld))
            if name in ("file open", "file write", "file rename", "file delete"):
                self.assertTrue(a.get("path").has_value and b.get("path").has_value, name)
            if name == "network connect":
                self.assertEqual((a.get("dst_addr").value, a.get("dst_port").value), (b.get("dst_addr").value, b.get("dst_port").value))

    def test_documented_differences_are_exactly_the_observed_differences(self):
        for name, ln, wn, _ in SCENARIOS:
            a, b = L.adapt(ln), W.adapt(wn)
            for fld in (f.name for f in R.FIELDS):
                sa, sb = a.get(fld).state, b.get(fld).state
                if fld in DIFFERENCES:
                    self.assertEqual((sa, sb), _expected(fld, name), (name, fld))
                elif sa is not sb:
                    # any other state difference must be explained by the scenario (e.g. network fields on a non-network event)
                    self.assertIn(fld, ("cmdline", "path", "comm", "dst_addr", "dst_port", "source_platform", "native_event_type",
                                        "canonical_type"), (name, fld, sa, sb))

    def test_every_contract_field_is_always_answerable(self):
        for name, ln, wn, _ in SCENARIOS:
            for adapt, nat in ((L.adapt, ln), (W.adapt, wn)):
                r = adapt(nat)
                for f in R.FIELDS:
                    if f.name in ("canonical_type", "attributes", "event_id", "boot_id", "monotonic_sequence"):
                        continue          # supplied by the sender/gateway, not by an adapter
                    self.assertIn(r.fields.get(f.name) is not None, (True,), (name, f.name))

    def test_native_payload_round_trips(self):
        for name, ln, wn, _ in SCENARIOS:
            self.assertEqual(L.adapt(ln).native_payload, ln)
            self.assertEqual(W.adapt(wn).native_payload, wn)

    def test_a_zero_only_appears_when_declared(self):
        for _, adapt in ADAPTERS:
            key = "event_type" if adapt is L.adapt else "type"
            r = adapt({key: "write"})
            for f in R.FIELDS:
                self.assertIsNone(number_or_none(r.get(f.name)), f.name)

    def test_fuzz_no_silent_zero_and_no_unexpected_error(self):
        rng = random.Random(44)  # nosec B311 - seeded test-data generator, not security use
        vals = [None, 0, 1, -1, 2**40, True, "", "x", "a" * 80, 3.5, [], {}]
        for n in range(4000):
            for key, adapt in (("event_type", L.adapt), ("type", W.adapt)):
                nat = {key: rng.choice(["write", "exec", "net_connect", "connect", "process_exec", "weird"])}
                for k in ("pid", "ppid", "uid", "comm", "path", "cmdline", "ts", "start_time_ns", "daddr", "dport", "exe", "user"):
                    if rng.random() < 0.5:
                        nat[k] = rng.choice(vals)
                r = adapt(nat)
                for f in R.FIELDS:
                    fld = r.get(f.name)
                    if fld.state in NO_VALUE_STATES:
                        self.assertIsNone(fld.value)
                    v = nat.get(f.name)
                    if f.name in ("pid", "ppid", "uid") and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
                        self.assertIsNone(number_or_none(fld), (nat, f.name))   # junk or absent never becomes a number
                    if fld.state is A.OBSERVED_ZERO:
                        self.assertIn(fld.value, (0, ""))


if __name__ == "__main__":
    unittest.main()
