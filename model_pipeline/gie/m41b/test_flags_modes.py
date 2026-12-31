"""M4.1b B3 tests: absent, null, zero, set and invalid flags stay distinct; modes behave as described; the description of the live rule is checked against the real rule."""
import importlib.util
import os
import sys
import unittest

from model_pipeline.gie.m41b import flags_modes as F
from model_pipeline.gie.m41b.flags_modes import FlagState as S
from model_pipeline.gie.m41b.flags_modes import Intent as I
from model_pipeline.gie.m41b.flags_modes import Mode

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
P = "/etc/systemd/system/x.service"


def _rules():
    spec = importlib.util.spec_from_file_location("m41b_flags_rules", os.path.join(ROOT, "detection", "rules.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["m41b_flags_rules"] = m
    spec.loader.exec_module(m)
    return m


def _ev(**k):
    d = {"type": "open", "comm": "cat", "file": P}
    d.update(k)
    return d


class States(unittest.TestCase):
    def test_absent_is_not_zero(self):
        a, z = F.classify(_ev()), F.classify(_ev(flags=0))
        self.assertEqual((a.state, a.value, a.intent), (S.ABSENT, None, I.UNKNOWN))
        self.assertEqual((z.state, z.value, z.intent), (S.ZERO, 0, I.READ_ONLY))
        self.assertNotEqual(a, z)

    def test_null(self):
        self.assertEqual((F.classify(_ev(flags=None)).state, F.classify(_ev(flags=None)).intent), (S.NULL, I.UNKNOWN))

    def test_write_flags(self):
        for v in (1, 2, 0o100, 0o1000, 0o2000, 577, 0o101, 0o2001):
            e = F.classify(_ev(flags=v))
            self.assertEqual((e.state, e.intent), (S.SET, I.WRITE_INTENT), v)

    def test_nonzero_without_write_bit_is_read_only(self):
        e = F.classify(_ev(flags=0o2000000))                    # O_CLOEXEC only
        self.assertEqual((e.state, e.intent), (S.SET, I.READ_ONLY))

    def test_invalid_values(self):
        for v in (True, False, "577", "", 1.5, 577.0, -1, 2 ** 40, [1], {}):
            e = F.classify(_ev(flags=v))
            self.assertEqual((e.state, e.intent), (S.INVALID, I.UNKNOWN), repr(v))

    def test_lsm_open_zero_is_not_read_only_evidence(self):
        e = F.classify(_ev(type="lsm_open", flags=0))
        self.assertEqual((e.state, e.intent), (S.ZERO, I.UNKNOWN))
        self.assertEqual(F.classify(_ev(type="lsm_open", flags=0), lsm_flags_populated=True).intent, I.READ_ONLY)

    def test_deterministic_and_input_unchanged(self):
        e = _ev(flags=577)
        before = dict(e)
        self.assertEqual(F.classify(e), F.classify(dict(e)))
        self.assertEqual(e, before)


class Modes(unittest.TestCase):
    def test_http_mode_drops_flags(self):
        self.assertNotIn("flags", F.apply_mode(_ev(flags=577), Mode.HTTP))
        self.assertEqual(F.classify(F.apply_mode(_ev(flags=0), Mode.HTTP)).state, S.ABSENT)

    def test_export_zero_mode_hides_the_difference(self):
        self.assertEqual(F.apply_mode(_ev(), Mode.EXPORT_ZERO)["flags"], 0)
        self.assertEqual(F.classify(F.apply_mode(_ev(flags=577), Mode.EXPORT_ZERO)).intent, I.READ_ONLY)      # a real write would read as read-only: the export cannot represent it

    def test_topic_mode_keeps_the_event(self):
        e = _ev(flags=577)
        self.assertEqual(F.apply_mode(e, Mode.TOPIC), e)
        self.assertIsNot(F.apply_mode(e, Mode.TOPIC), e)

    def test_linux_topic_and_http_example(self):
        read = _ev(flags=0)                                      # cat reading a unit file
        self.assertEqual(F.classify(F.apply_mode(read, Mode.TOPIC)).intent, I.READ_ONLY)
        self.assertEqual(F.classify(F.apply_mode(read, Mode.HTTP)).intent, I.UNKNOWN)


class AgainstRealRule(unittest.TestCase):
    def test_description_of_the_live_rule_is_correct(self):
        rules = _rules()
        for fl in ("absent", 0, 1, 577, 0o2000000, None, "577", True, -1):
            e = _ev() if fl == "absent" else _ev(flags=fl)
            live = rules.check_event(dict(e))
            fires = bool(live and live.rule_id == "R017")
            self.assertEqual(fires, F.live_r017_fires(F.classify(e)), repr(fl))

    def test_lsm_open_matches_the_live_rule_description(self):
        rules = _rules()
        for fl in ("absent", 0, 577):
            e = _ev(type="lsm_open") if fl == "absent" else _ev(type="lsm_open", flags=fl)
            live = rules.check_event(dict(e))
            self.assertEqual(bool(live and live.rule_id == "R017"), F.live_r017_fires(F.classify(e, lsm_flags_populated=True)))


if __name__ == "__main__":
    unittest.main()
