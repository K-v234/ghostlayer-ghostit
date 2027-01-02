import re, unittest

from telemetry import registry as R
from telemetry import type_defs as T


class Definitions(unittest.TestCase):
    def test_every_unmapped_native_name_has_exactly_one_definition(self):
        unmapped = {e.native_type for e in R.NATIVE_EVENTS if not e.mapped_by_sender}
        self.assertEqual(set(T.DEF_BY_NATIVE), unmapped)
        self.assertEqual(len(T.TYPE_DEFS), len(T.DEF_BY_NATIVE), "a native name defined twice")

    def test_a_name_the_sender_maps_is_not_redefined(self):
        mapped = {e.native_type for e in R.NATIVE_EVENTS if e.mapped_by_sender}
        self.assertFalse(mapped & set(T.DEF_BY_NATIVE))

    def test_every_definition_is_written_out(self):
        for d in T.TYPE_DEFS:
            self.assertTrue(d.semantics.strip(), d.native_type)
            self.assertTrue(d.evidence.strip(), d.native_type)
            self.assertIn(d.family, T.FAMILIES, d.native_type)
            self.assertRegex(d.canonical_type, r"^[a-z][a-z0-9_]*$", d.native_type)

    def test_evidence_is_one_of_the_two_labels(self):
        for d in T.TYPE_DEFS:
            self.assertTrue(d.evidence.startswith(("CODE-DERIVED", "SOURCE-MEANING")), d.native_type)

    def test_no_canonical_collides_with_a_sender_canonical_unless_meaning_is_shared(self):
        """A definition may reuse a sender canonical name (openat2 is an open) but only when it is flagged cross-platform-comparable
        with the existing entries; any other reuse would silently change what file_open and the others mean."""
        for d in T.TYPE_DEFS:
            if d.canonical_type in R.MAPPER_CANONICAL:
                self.assertEqual((d.native_type, d.canonical_type), ("openat2", "file_open"))

    def test_cross_platform_flag_means_a_counterpart_exists(self):
        by_canon = {}
        for d in T.TYPE_DEFS:
            by_canon.setdefault(d.canonical_type, []).append(d.native_type)
        for d in T.TYPE_DEFS:
            plats = set(R.BY_NATIVE[d.native_type].platforms)
            others = set()
            for n in by_canon[d.canonical_type]:
                if n != d.native_type:
                    others |= set(R.BY_NATIVE[n].platforms)
            if d.canonical_type in R.MAPPER_CANONICAL:
                for e in R.NATIVE_EVENTS:
                    if e.mapped_by_sender and e.canonical_type == d.canonical_type:
                        others |= set(e.platforms)
            shared = bool(plats & {"linux"} and others & {"windows"}) or bool(plats & {"windows"} and others & {"linux"}) \
                or {"linux", "windows"} <= plats
            self.assertEqual(d.cross_platform, shared, d.native_type)

    def test_cross_platform_groups_join_both_platforms(self):
        g = T.cross_platform_groups()
        self.assertEqual(set(g["memory_exec_map"]), {"mmap_exec", "memory_exec"})
        self.assertEqual(set(g["net_listen"]), {"listen", "net_listen"})

    def test_platform_specific_names_are_not_joined_to_the_other_platform(self):
        for n in ("thread_inject", "ptrace", "clone", "thread_create", "token_elevate", "setuid"):
            self.assertFalse(T.definition_for(n).cross_platform, n)
        self.assertNotEqual(T.definition_for("thread_inject").canonical_type, T.definition_for("ptrace").canonical_type)

    def test_double_counting_is_called_out_where_it_exists(self):
        for n in ("accept", "accept4", "tcp_accept", "lsm_open"):
            self.assertRegex(T.definition_for(n).caution, r"(?i)do not add")

    def test_fixed_zero_values_of_auth_failure_are_flagged(self):
        self.assertIn("fixed 0", T.definition_for("auth_failure").caution)

    def test_unknown_name_has_no_definition(self):
        self.assertIsNone(T.definition_for("never_seen_type"))
        self.assertIsNone(T.definition_for("exec"))

    def test_registry_behaviour_is_unchanged(self):
        """Defining a type here must not change what the live path does: the registry still passes the native name through."""
        for d in T.TYPE_DEFS:
            self.assertEqual(R.canonical_for(d.native_type), d.native_type)

    def test_names_come_from_the_agent_sources_not_from_here(self):
        """Every defined native name is a registered one, so a typo here cannot add an event the agents never send."""
        for d in T.TYPE_DEFS:
            self.assertIn(d.native_type, R.BY_NATIVE)


if __name__ == "__main__":
    unittest.main()
