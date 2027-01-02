import os, re, unittest

from telemetry.availability import Availability as A, Field, number_or_none, NO_VALUE_STATES
from telemetry.record import CanonicalRecord
from telemetry import registry as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class Availability(unittest.TestCase):
    def test_no_value_states_refuse_a_value(self):
        for s in NO_VALUE_STATES:
            with self.assertRaises(ValueError):
                Field(s, 0)
            self.assertIsNone(number_or_none(Field(s)))

    def test_value_states_need_a_value(self):
        for s in (A.OBSERVED, A.OBSERVED_ZERO, A.TRUNCATED, A.PARTIAL):
            with self.assertRaises(ValueError):
                Field(s)

    def test_zero_must_be_declared(self):
        with self.assertRaises(ValueError):
            Field(A.OBSERVED, 0)
        with self.assertRaises(ValueError):
            Field(A.OBSERVED_ZERO, 5)
        self.assertEqual(number_or_none(Field(A.OBSERVED_ZERO, 0)), 0)
        self.assertEqual(number_or_none(Field(A.OBSERVED, 7)), 7)

    def test_bool_is_not_a_number(self):
        self.assertIsNone(number_or_none(Field(A.OBSERVED, True)))

    def test_derived_provenance(self):
        with self.assertRaises(ValueError):
            Field(A.DERIVED, 3, provenance="native")
        Field(A.DERIVED, 3, provenance="derived")

    def test_unknown_provenance(self):
        with self.assertRaises(ValueError):
            Field(A.OBSERVED, 1, provenance="guess")


class Registry(unittest.TestCase):
    def test_every_field_has_written_semantics(self):
        for f in R.FIELDS:
            self.assertTrue(f.semantics and f.unit and f.clock_or_scope, f.name)

    def test_unique_native_names(self):
        names = [e.native_type for e in R.NATIVE_EVENTS]
        self.assertEqual(len(names), len(set(names)))

    def test_every_entry_has_evidence_and_platform(self):
        for e in R.NATIVE_EVENTS:
            self.assertTrue(e.evidence, e.native_type)
            self.assertTrue(e.platforms and all(p in ("linux", "windows", "unverified") for p in e.platforms))

    def test_unmapped_name_passes_through_unchanged(self):
        self.assertEqual(R.canonical_for("entropy_read"), "entropy_read")
        self.assertEqual(R.canonical_for("never_seen_type"), "never_seen_type")

    def test_matches_sender_mapper(self):
        """The registry must agree with agent/sender/src/mapper.rs canonical_type(), arm for arm (read-only parse)."""
        src = _read("agent/sender/src/mapper.rs")
        body = src.split("pub fn canonical_type", 1)[1].split("pub fn map_event", 1)[0]
        arms = {}
        for names, target in re.findall(r'((?:"[a-z0-9_]+"\s*\|?\s*)+)=>\s*"([a-z0-9_]+)"', body):
            for n in re.findall(r'"([a-z0-9_]+)"', names):
                arms[n] = target
        mapped = {e.native_type: e.canonical_type for e in R.NATIVE_EVENTS if e.mapped_by_sender}
        # The contract v1 definitions (telemetry/type_defs.py) are emitted by the sender too, except names that map to themselves.
        from telemetry import type_defs as T
        defined = {d.native_type: d.canonical_type for d in T.TYPE_DEFS if d.native_type != d.canonical_type}
        self.assertFalse(set(mapped) & set(defined))
        self.assertEqual(arms, {**mapped, **defined})
        self.assertEqual(set(mapped.values()), set(R.MAPPER_CANONICAL))

    def test_native_names_exist_in_agent_sources(self):
        agents = ""
        for base in ("agent/rust/src", "agent/sender/src", "windows-agent/src"):
            for dp, _, fs in os.walk(os.path.join(ROOT, base)):
                for f in fs:
                    if f.endswith((".rs", ".cpp", ".h", ".hpp", ".c")):
                        with open(os.path.join(dp, f), encoding="utf-8", errors="replace") as fh:
                            agents += fh.read()
        missing = [e.native_type for e in R.NATIVE_EVENTS if '"%s"' % e.native_type not in agents and '\\"%s\\"' % e.native_type not in agents]
        self.assertEqual(missing, [], "registry names not found as string literals in agent sources")


class Record(unittest.TestCase):
    def test_native_payload_round_trips_and_is_copied(self):
        payload = {"event_type": "write", "pid": 0, "path": "/x", "nested": {"a": [1]}}
        r = CanonicalRecord("write", payload)
        payload["nested"]["a"].append(2)
        self.assertEqual(r.native_payload, {"event_type": "write", "pid": 0, "path": "/x", "nested": {"a": [1]}})
        self.assertEqual(r.canonical_type, "file_write")

    def test_absent_field_is_missing_not_zero(self):
        r = CanonicalRecord("file_write", {})
        f = r.get("pid")
        self.assertIs(f.state, A.MISSING)
        self.assertIsNone(number_or_none(f))

    def test_zero_pid_can_be_declared(self):
        r = CanonicalRecord("file_write", {"pid": 0}, {"pid": Field(A.OBSERVED_ZERO, 0, native_name="pid")})
        self.assertEqual(number_or_none(r.get("pid")), 0)

    def test_unknown_field_rejected(self):
        with self.assertRaises(ValueError):
            CanonicalRecord("write", {}, {"not_a_field": Field(A.OBSERVED, 1)})
        with self.assertRaises(KeyError):
            CanonicalRecord("write", {}).get("not_a_field")


class Isolation(unittest.TestCase):
    def test_no_live_module_imports_telemetry(self):
        hits = []
        for dp, dn, fs in os.walk(ROOT):
            # evidence/ is the only other offline package allowed to import telemetry (its own test proves nothing live imports it)
            dn[:] = [d for d in dn if d not in (".git", "node_modules", "telemetry", "evidence", "target", "vendor")]
            for f in fs:
                if f.endswith(".py"):
                    p = os.path.join(dp, f)
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        if re.search(r"^\s*(from|import)\s+telemetry\b", fh.read(), re.M):
                            hits.append(os.path.relpath(p, ROOT))
        self.assertEqual(hits, [])



class PipelineRows(unittest.TestCase):
    def test_pipeline_rows_are_not_native_events(self):
        self.assertIn("detection", R.PIPELINE_ROWS)
        for t in R.PIPELINE_ROWS:
            self.assertNotIn(t, R.BY_NATIVE)
            self.assertEqual(R.canonical_for(t), t)      # passes through unchanged; never mapped to an activity type


if __name__ == "__main__":
    unittest.main()
