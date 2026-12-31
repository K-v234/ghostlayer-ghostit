"""M4.1b B2 tests: every verified vssadmin shape, executable and path variants, wrappers, truncation and near misses. Shapes come from the M4.1b B0a counts and from public tool syntax."""
import unittest

from model_pipeline.gie.m41b import cmdline_norm as N
from model_pipeline.gie.m41b.cmdline_norm import Completeness as K
from model_pipeline.gie.m41b.cmdline_norm import Outcome as O
from model_pipeline.gie.m41b.cmdline_norm import match_recovery_inhibit as M


class VerifiedShapes(unittest.TestCase):
    def test_full_shape_both_spellings(self):
        for a in ("delete shadows /all /quiet", "delete shadows /all /quiet "):
            r = M("vssadmin.exe", a)
            self.assertEqual((r.outcome, r.rule, r.completeness), (O.MATCH, "vssadmin_delete_shadows", K.COMPLETE), a)

    def test_flags_only_shape_is_unscorable(self):
        r = M("vssadmin.exe", "/all /quiet")
        self.assertEqual((r.outcome, r.rule), (O.UNSCORABLE, ""))
        self.assertIn("flags only", r.explanation)

    def test_list_shadows_is_no_match(self):
        r = M("vssadmin.exe", "list shadows")
        self.assertEqual(r.outcome, O.NO_MATCH)

    def test_raw_input_preserved(self):
        r = M("VSSADMIN.EXE", "Delete  Shadows /all /quiet ")
        self.assertEqual((r.raw_comm, r.raw_args), ("VSSADMIN.EXE", "Delete  Shadows /all /quiet "))
        self.assertEqual(r.outcome, O.MATCH)
        self.assertIn("normalise_exe", r.ops)
        self.assertIn("collapse_whitespace", r.ops)


class Variants(unittest.TestCase):
    def test_executable_forms(self):
        for comm in ("vssadmin", "vssadmin.exe", "VssAdmin.EXE", "C:\\Windows\\System32\\vssadmin.exe", '"C:\\Program Files\\x y\\vssadmin.exe"', "/c/windows/system32/vssadmin.exe"):
            self.assertEqual(M(comm, "delete shadows /all").outcome, O.MATCH, comm)

    def test_case_and_whitespace(self):
        self.assertEqual(M("vssadmin.exe", "  DELETE\tSHADOWS   /ALL  ").outcome, O.MATCH)

    def test_flags_before_subcommand(self):
        self.assertEqual(M("vssadmin.exe", "/quiet delete shadows /all").outcome, O.MATCH)

    def test_program_plus_arguments_with_comm(self):
        r = M("vssadmin.exe", "vssadmin.exe delete shadows /all")
        self.assertEqual(r.outcome, O.MATCH)
        self.assertIn("drop_leading_exe_token", r.ops)

    def test_program_plus_arguments_without_comm(self):
        r = M("", '"C:\\Windows\\System32\\vssadmin.exe" delete shadows /all /quiet')
        self.assertEqual(r.outcome, O.MATCH)
        self.assertIn("exe_from_args", r.ops)
        self.assertEqual(M(None, "vssadmin delete shadows").outcome, O.MATCH)

    def test_arguments_only_no_executable_is_unscorable(self):
        for a in ("delete shadows /all /quiet", "/all /quiet", "delete shadows"):
            r = M("", a)
            self.assertEqual((r.outcome, r.completeness), (O.UNSCORABLE, K.NO_EXECUTABLE), a)
            self.assertEqual(M(None, a).outcome, O.UNSCORABLE)

    def test_no_arguments(self):
        for a in ("", "   ", None):
            self.assertEqual((M("vssadmin.exe", a).outcome, M("vssadmin.exe", a).completeness), (O.UNSCORABLE, K.NO_ARGS))

    def test_other_recovery_tools(self):
        self.assertEqual(M("wmic.exe", "shadowcopy delete").outcome, O.MATCH)
        self.assertEqual(M("wmic.exe", "shadowcopy where id='1' delete").outcome, O.MATCH)
        self.assertEqual(M("wbadmin.exe", "delete catalog -quiet").outcome, O.MATCH)
        self.assertEqual(M("wbadmin.exe", "delete systemstatebackup").outcome, O.MATCH)
        self.assertEqual(M("bcdedit.exe", "/set {default} recoveryenabled no").outcome, O.MATCH)
        self.assertEqual(M("bcdedit.exe", "/set {default} bootstatuspolicy ignoreallfailures").outcome, O.MATCH)


class Wrappers(unittest.TestCase):
    def test_cmd_c_wrapper(self):
        r = M("cmd.exe", "/c vssadmin delete shadows /all /quiet")
        self.assertEqual(r.outcome, O.MATCH)
        self.assertIn("unwrap_cmd", r.ops)

    def test_cmd_c_quoted_inner(self):
        self.assertEqual(M("cmd.exe", '/c "vssadmin.exe delete shadows /all"').outcome, O.MATCH)

    def test_nested_wrappers(self):
        self.assertEqual(M("cmd.exe", "/c cmd /c vssadmin delete shadows /all").outcome, O.MATCH)

    def test_wrapper_around_other_command(self):
        self.assertEqual(M("cmd.exe", "/c dir C:\\").outcome, O.NO_MATCH)

    def test_unsupported_wrappers_are_unscorable_not_no_match(self):
        for comm, a in (("powershell.exe", "-Command vssadmin delete shadows /all /quiet"), ("powershell.exe", "vssadmin.exe delete shadows /all"), ("conhost.exe", "vssadmin delete shadows /all"),
                        ("echo.exe", "vssadmin delete shadows"), ("python.exe", "-c os.system('wbadmin delete catalog')"), ("powershell.exe", "-c wmic shadowcopy delete"),
                        ("cmd.exe", "/c echo vssadmin delete shadows")):
            r = M(comm, a)
            self.assertEqual((r.outcome, r.rule), (O.UNSCORABLE, ""), (comm, a))
            self.assertIn("unsupported_wrapper", r.ops)
            self.assertIn("not judged", r.explanation)

    def test_unrelated_programs_stay_no_match(self):
        for comm, a in (("powershell.exe", "-Command Get-Date"), ("cmd.exe", "/c dir C:\\"), ("notepad.exe", "delete shadows /all")):
            self.assertEqual(M(comm, a).outcome, O.NO_MATCH, (comm, a))

    def test_wrapper_with_flags_only_inner_is_unscorable(self):
        self.assertEqual(M("cmd.exe", "/c vssadmin.exe /all /quiet").outcome, O.UNSCORABLE)


class Truncation(unittest.TestCase):
    CAP = "vssadmin delete shadows /for=c: /oldest /quiet /x"

    def test_truncated_after_evidence_still_matches(self):
        a = ("delete shadows /all /quiet /for=C:\\ /shadow={0000" + "0" * 12)[:55]
        self.assertEqual(len(a.encode()), 55)
        r = M("vssadmin.exe", a)
        self.assertEqual((r.outcome, r.completeness), (O.MATCH, K.TRUNCATED))

    def test_cut_inside_the_deciding_word_is_unscorable(self):
        a = ("/quiet /for=C: /oldest /another /flag /andanother /flags delete shadow")[:55]
        self.assertEqual(len(a.encode()), 55)
        r = M("vssadmin.exe", a)
        self.assertEqual((r.completeness, r.outcome), (K.TRUNCATED, O.UNSCORABLE))       # only flags are whole: no sub-command observed

    def test_last_token_at_the_cap_is_not_evidence(self):
        a = "/q" + "x" * (55 - len("/q delete shadows")) + " delete shadows"
        self.assertEqual(len(a.encode()), 55)                                            # 'shadows' touches the cap and may be cut
        r = M("vssadmin.exe", a)
        self.assertEqual((r.completeness, r.outcome), (K.TRUNCATED, O.UNSCORABLE))
        self.assertIn("possible_truncation", r.ops)

    def test_whole_last_token_at_the_cap_counts(self):
        a = ("delete shadows /all /quiet").ljust(55)                                      # cap reached by trailing space: the last token ended before the cut
        self.assertEqual(len(a), 55)
        self.assertEqual(M("vssadmin.exe", a).outcome, O.MATCH)

    def test_short_line_is_not_truncated(self):
        self.assertEqual(M("vssadmin.exe", "list shadows").completeness, K.COMPLETE)

    def test_truncated_non_matching_cannot_be_no_match(self):
        a = ("list shadows " + "/for=C: " * 6)[:55]
        self.assertEqual(M("wmic.exe", ("os get caption /format:list " * 3)[:55]).outcome, O.UNSCORABLE)
        self.assertEqual(M("bcdedit.exe", ("/enum all /v " * 6)[:55]).outcome, O.UNSCORABLE)
        self.assertEqual(M("vssadmin.exe", a).outcome, O.NO_MATCH)                 # a vssadmin sub-command that is not delete is decided at its first word


class NearMisses(unittest.TestCase):
    def test_false_positive_near_matches(self):
        for comm, args in (("vssadmin.exe", "delete shadowstorage /for=c:"), ("vssadmin.exe", "resize shadowstorage /for=c: /on=c: /maxsize=401MB"), ("vssadmin.exe", "list shadowstorage"),
                           ("svssadmin.exe", "delete shadows /all"), ("notepad.exe", "delete shadows /all"), ("wmic.exe", "os get caption"),
                           ("wmic.exe", "shadowcopy list brief"), ("wbadmin.exe", "start backup -backupTarget:E:"), ("wbadmin.exe", "get versions"), ("bcdedit.exe", "/enum"),
                           ("bcdedit.exe", "/set {current} nx OptIn")):
            self.assertEqual(M(comm, args).outcome, O.NO_MATCH, (comm, args))

    def test_non_string_inputs_do_not_raise(self):
        r = M(12, ["x"])
        self.assertEqual(r.outcome, O.UNSCORABLE)
        self.assertIn("ignored_non_string_comm", r.ops)

    def test_deterministic(self):
        self.assertEqual(M("vssadmin.exe", "delete shadows /all"), M("vssadmin.exe", "delete shadows /all"))


class Tokeniser(unittest.TestCase):
    def test_quotes_and_backslashes(self):
        t, q = N.tokenise('"C:\\Program Files\\a b.exe" /x "" y')
        self.assertEqual((t, q), (["C:\\Program Files\\a b.exe", "/x", "", "y"], False))
        self.assertTrue(N.tokenise('a "b c')[1])


if __name__ == "__main__":
    unittest.main()
