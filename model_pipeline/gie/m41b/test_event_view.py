"""M4.1b B1 tests: canonical mapping, preservation of native fields, malformed versus unsupported, and rule applicability. Synthetic events only."""
import importlib.util
import os
import sys
import unittest

from model_pipeline.gie.m41b import event_view as EV
from model_pipeline.gie.m41b.event_view import Applicability, Outcome, State, canonicalise, eligibility, rule_view

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _live_rules():
    spec = importlib.util.spec_from_file_location("m41b_test_rules", os.path.join(ROOT, "detection", "rules.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["m41b_test_rules"] = m
    spec.loader.exec_module(m)
    return m


class Mapping(unittest.TestCase):
    def test_windows_types_map_to_canonical(self):
        for native, canon in (("process_exec", "exec"), ("net_connect", "connect"), ("file_delete", "unlink"), ("file_write", "write"), ("file_open", "open")):
            ce = canonicalise({"type": native, "comm": "Foo.EXE"}, "windows")
            self.assertEqual((ce.state, ce.native_type, ce.canonical_type), (State.OK, native, canon))

    def test_windows_comm_normalised_native_kept(self):
        ce = canonicalise({"type": "process_exec", "comm": "C:\\Windows\\System32\\VSSADMIN.EXE"}, "windows")
        self.assertEqual((ce.comm_native, ce.comm_norm), ("C:\\Windows\\System32\\VSSADMIN.EXE", "vssadmin"))
        self.assertEqual(canonicalise({"type": "process_exec", "comm": '"powershell.exe"'}, "windows").comm_norm, "powershell")
        self.assertEqual(canonicalise({"type": "process_exec", "comm": "python"}, "windows").comm_norm, "python")

    def test_linux_is_identity(self):
        e = {"type": "open", "comm": "Bash", "file": "/tmp/x", "flags": 0}
        ce = canonicalise(e, "linux")
        self.assertEqual((ce.canonical_type, ce.comm_norm), ("open", "Bash"))               # no case folding on Linux
        self.assertEqual(rule_view(ce), e)

    def test_linux_unknown_type_passes_through(self):
        ce = canonicalise({"type": "dup2", "comm": "bash"}, "linux")
        self.assertEqual((ce.state, ce.canonical_type), (State.OK, "dup2"))

    def test_unknown_windows_type_is_unsupported_not_malformed(self):
        ce = canonicalise({"type": "registry_set", "comm": "reg.exe"}, "windows")
        self.assertEqual((ce.state, ce.canonical_type), (State.UNSUPPORTED, None))
        self.assertIsNone(rule_view(ce))

    def test_engine_record_is_unsupported_on_windows(self):
        ce = canonicalise({"type": "detection", "comm": "detection:C14_LOLBIN"}, "windows")
        self.assertEqual(ce.state, State.UNSUPPORTED)
        self.assertIn("engine-written", ce.reasons[0])

    def test_mapping_is_deterministic(self):
        e = {"type": "file_write", "comm": "A.exe", "file": "C:\\x"}
        self.assertEqual(canonicalise(e, "windows"), canonicalise(dict(e), "windows"))


class Preservation(unittest.TestCase):
    def test_native_fields_preserved_and_not_invented(self):
        e = {"type": "net_connect", "comm": "Chrome.exe", "daddr": "1.2.3.4", "pid": 7, "extra_native": {"a": 1}}
        ce = canonicalise(e, "windows")
        self.assertEqual(dict(ce.native), e)
        v = rule_view(ce)
        self.assertEqual(set(v), set(e))                          # no new key
        self.assertNotIn("dport", v)
        self.assertNotIn("flags", v)
        self.assertEqual((v["type"], v["comm"], v["extra_native"]), ("connect", "chrome", {"a": 1}))

    def test_view_does_not_change_input(self):
        e = {"type": "process_exec", "comm": "Cmd.EXE", "args": "/c dir"}
        before = dict(e)
        ce = canonicalise(e, "windows")
        rule_view(ce)
        self.assertEqual(e, before)
        with self.assertRaises(TypeError):
            ce.native["type"] = "x"                              # the extension structure is read-only

    def test_native_comm_option_keeps_exe(self):
        ce = canonicalise({"type": "process_exec", "comm": "powershell.exe", "args": "-enc x"}, "windows")
        self.assertEqual(rule_view(ce, native_comm=True)["comm"], "powershell.exe")

    def test_missing_and_null_are_distinct(self):
        ce = canonicalise({"type": "file_open", "comm": "a.exe", "file": None, "flags": None}, "windows")
        self.assertIn("args", ce.missing)
        self.assertNotIn("file", ce.missing)
        self.assertEqual(set(ce.null_fields), {"file", "flags"})
        self.assertFalse(ce.observed("file"))
        self.assertFalse(ce.observed("args"))


class Malformed(unittest.TestCase):
    def test_malformed_inputs(self):
        for bad in (None, 5, "x", [1], {}, {"type": None}, {"type": 3}, {"type": ""}):
            ce = canonicalise(bad, "windows")
            self.assertEqual(ce.state, State.MALFORMED, bad)
            self.assertIsNone(rule_view(ce))
            self.assertEqual(eligibility("R003", ce)[0], Outcome.MALFORMED)

    def test_unknown_platform_is_malformed(self):
        self.assertEqual(canonicalise({"type": "exec"}, "macos").state, State.MALFORMED)

    def test_non_string_comm_is_kept_as_missing_comm(self):
        ce = canonicalise({"type": "process_exec", "comm": 12}, "windows")
        self.assertEqual((ce.state, ce.comm_native, ce.comm_norm), (State.OK, None, None))
        self.assertIn("comm is not a string", ce.reasons)


class Applicability_(unittest.TestCase):
    def test_every_rule_has_both_platform_statuses(self):
        for r, s in EV.RULE_SPECS.items():
            self.assertIn(s.linux, Applicability)
            self.assertIn(s.windows, Applicability)
            self.assertEqual(s.linux, Applicability.APPLICABLE, r)         # Linux is identity: every rule applies
            if s.windows is not Applicability.APPLICABLE:
                self.assertTrue(s.windows_reason, r)

    def test_table_covers_the_live_rules(self):
        want = {"R%03d" % i for i in range(1, 19) if i != 13} | {"C14_CMDLINE", "C14_CHAIN", "T1490"}        # detection/rules.py has no R013
        self.assertEqual(set(EV.RULE_SPECS), want)

    def test_statuses_for_windows(self):
        t = EV.applicability_table()
        self.assertEqual(t["R001"]["windows"], "UNSUPPORTED")
        for r in ("R002", "R006", "R007", "R008", "R009", "R010", "R011", "R014", "R017"):
            self.assertEqual(t[r]["windows"], "NOT_APPLICABLE", r)
        for r in ("R003", "R004", "R005", "R012", "R015", "R016", "R018", "C14_CMDLINE", "C14_CHAIN", "T1490"):
            self.assertEqual(t[r]["windows"], "APPLICABLE", r)

    def test_event_level_outcomes(self):
        pe = canonicalise({"type": "process_exec", "comm": "vssadmin.exe", "args": "delete shadows /all /quiet"}, "windows")
        self.assertEqual(eligibility("R018", pe)[0], Outcome.EVALUATED)
        self.assertEqual(eligibility("R008", pe)[0], Outcome.NOT_APPLICABLE)          # exec event, rule is Linux-path specific
        self.assertEqual(eligibility("R003", pe)[0], Outcome.NOT_ELIGIBLE)           # rule looks at connect events only
        fo = canonicalise({"type": "file_open", "comm": "bash.exe", "file": "/tmp/x"}, "windows")
        self.assertEqual(eligibility("R014", fo)[0], Outcome.NOT_APPLICABLE)
        self.assertEqual(eligibility("R015", fo)[0], Outcome.EVALUATED)

    def test_missing_field_is_unscorable_not_clean(self):
        nc = canonicalise({"type": "net_connect", "comm": "python.exe", "daddr": "8.8.8.8"}, "windows")
        self.assertEqual(eligibility("R004", nc)[0], Outcome.EVALUATED)
        self.assertEqual(eligibility("R003", nc), (Outcome.UNSCORABLE, "field dport not observed"))
        nc0 = canonicalise({"type": "net_connect", "comm": "python.exe", "daddr": "8.8.8.8", "dport": 0}, "windows")
        self.assertEqual(eligibility("R003", nc0)[0], Outcome.UNSCORABLE)              # a zero port was never observed
        ok = canonicalise({"type": "net_connect", "comm": "python.exe", "daddr": "8.8.8.8", "dport": 4444}, "windows")
        self.assertEqual(eligibility("R003", ok)[0], Outcome.EVALUATED)

    def test_empty_args_on_exec_unscorable_on_other_types_not_a_gap(self):
        ex = canonicalise({"type": "process_exec", "comm": "vssadmin.exe", "args": ""}, "windows")
        self.assertEqual(eligibility("R018", ex)[0], Outcome.UNSCORABLE)
        fw = canonicalise({"type": "file_write", "comm": "a.exe", "file": "C:\\x"}, "windows")
        self.assertEqual(eligibility("R018", fw)[0], Outcome.NOT_ELIGIBLE)

    def test_unsupported_event_is_not_evaluated(self):
        ce = canonicalise({"type": "registry_set", "comm": "reg.exe", "args": "x"}, "windows")
        for r in EV.RULE_SPECS:
            self.assertEqual(eligibility(r, ce)[0], Outcome.UNSUPPORTED)

    def test_linux_events_are_evaluated(self):
        ce = canonicalise({"type": "open", "comm": "bash", "file": "/tmp/x.sh"}, "linux")
        self.assertEqual(eligibility("R014", ce)[0], Outcome.EVALUATED)
        self.assertEqual(eligibility("R017", ce)[0], Outcome.EVALUATED)
        self.assertEqual(eligibility("R001", ce)[0], Outcome.NOT_ELIGIBLE)


class AgainstRealRules(unittest.TestCase):
    """The table must agree with the real rule code, read only."""

    def setUp(self):
        self.rules = _live_rules()

    def test_linux_view_is_identical_for_the_live_rules(self):
        for e in ({"type": "open", "comm": "bash", "file": "/tmp/x.sh", "flags": 0}, {"type": "exec", "comm": "curl", "args": "-o /tmp/x"}, {"type": "connect", "comm": "nc", "daddr": "9.9.9.9", "dport": 4444},
                  {"type": "exec", "comm": "vssadmin", "args": "vssadmin delete shadows"}, {"type": "unlink", "comm": "rm", "file": "/var/log/x"}):
            a = self.rules.check_event(dict(e))
            b = self.rules.check_event(rule_view(canonicalise(e, "linux")))
            self.assertEqual(a and a.rule_id, b and b.rule_id)

    def test_comm_normalisation_exposes_comm_gated_rules(self):
        raw = {"type": "connect", "comm": "python.exe", "daddr": "8.8.8.8", "dport": 53}
        self.assertIsNone(self.rules.check_event(dict(raw)))                           # live: the Windows type and comm never reach R004
        d = self.rules.check_event(rule_view(canonicalise(dict(raw, type="net_connect"), "windows")))
        self.assertEqual(d.rule_id, "R004")

    def test_not_applicable_rule_would_fire_on_windows_content_but_is_withheld(self):
        raw = {"type": "file_open", "comm": "bash.exe", "file": "/tmp/x.sh"}
        ce = canonicalise(raw, "windows")
        self.assertEqual(self.rules.check_event(rule_view(ce)).rule_id, "R014")        # the unchanged rule can fire once types and names are mapped
        self.assertEqual(eligibility("R014", ce)[0], Outcome.NOT_APPLICABLE)           # the table withholds it: Linux path semantics

    def test_r018_literal_needs_the_program_name_in_args(self):
        shape = {"type": "process_exec", "comm": "vssadmin.exe", "args": "delete shadows /all /quiet"}
        self.assertIsNone(self.rules.check_event(rule_view(canonicalise(shape, "windows"))))     # visible but still no match: B2 deals with the shape


if __name__ == "__main__":
    unittest.main()
