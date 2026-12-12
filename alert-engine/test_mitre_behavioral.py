import unittest

import apt_window as aw
import mitre_mapper as mm

AS, T = mm.AlertSource, mm.T

CASES = [
    ("Sensitive file access: 5 sensitive files in 60s", "TA0006"),
    ("Credential File Access; T1552", "TA0006"),
    ("Persistence Location Write; T1547", "TA0003"),
    ("Behavioral anomaly: User process setting UID to root", "TA0004"),
    ("Bulk file access: 400 files in 60s", "TA0009"),
    ("Internal fan-out: 3 private hosts on admin ports in 3600s", "TA0008"),
]


class BehavioralMappingTests(unittest.TestCase):
    def test_reasons_with_evidence_get_a_real_tactic(self):
        for reason, tactic in CASES:
            tag = mm.map_alert(source=AS.BEHAVIORAL_AI, reason=reason)
            self.assertEqual(tag.tactic_id, tactic, reason)

    def test_new_tactics_use_the_apt_window(self):
        for reason, _ in CASES:
            tag = mm.map_alert(source=AS.BEHAVIORAL_AI, reason=reason)
            self.assertEqual(aw.select_window(tag).window_type, aw.WindowType.APT, reason)

    def test_no_evidence_stays_unknown(self):
        for r in ("Suspicious executable-memory activity", "zzz nothing recognisable"):
            self.assertEqual(mm.map_alert(source=AS.BEHAVIORAL_AI, reason=r), T.UNKNOWN, r)

    def test_existing_mappings_unchanged(self):
        self.assertEqual(mm.map_alert(source=AS.BEHAVIORAL_AI, reason="Failed password for root"), T.BRUTE_FORCE)
        self.assertEqual(mm.map_alert(source=AS.C15_RANSOMWARE, reason="ransomware burst"), T.RANSOMWARE)


if __name__ == "__main__":
    unittest.main()
