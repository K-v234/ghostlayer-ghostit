import os, unittest

from telemetry import coverage_table as C, registry as R
from telemetry.conformance import SCENARIOS

PATH = os.path.join(os.path.dirname(__file__), "COVERAGE.md")


class Coverage(unittest.TestCase):
    def test_committed_file_is_current(self):
        with open(PATH, encoding="utf-8") as fh:
            self.assertEqual(fh.read().rstrip("\n"), C.render().rstrip("\n"),
                             "stale: run python -m telemetry.coverage_table > telemetry/COVERAGE.md")

    def test_every_event_and_field_has_a_row(self):
        t = C.render()
        for e in R.NATIVE_EVENTS:
            self.assertIn("| %s | " % e.native_type, t, e.native_type)
        for f in R.FIELDS:
            self.assertIn("| %s | " % f.name, t, f.name)

    def test_header_counts_match_the_registry(self):
        t = C.render()
        self.assertIn("%d registered" % len(R.NATIVE_EVENTS), t)
        self.assertEqual(len([l for l in t.splitlines() if l.startswith("| ") and l.count("|") == 6]), len(R.NATIVE_EVENTS) + 1)

    def test_field_table_has_one_column_per_scenario(self):
        hdr = [l for l in C.render().splitlines() if l.startswith("| field |")][0]
        self.assertEqual(hdr.count("|"), len(SCENARIOS) + 2)

    def test_differences_are_shown_per_platform_and_equal_states_once(self):
        t = C.render()
        self.assertIn("| pid | obs | obs |", t)
        self.assertIn("L NOTCOL / W obs", t)

    def test_states_never_render_as_zero_or_blank(self):
        self.assertNotIn("|  |", C.render().split("## B.")[1])


if __name__ == "__main__":
    unittest.main()
