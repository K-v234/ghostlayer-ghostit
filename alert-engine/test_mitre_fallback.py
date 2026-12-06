import unittest

import mitre_mapper as mm

AS, T = mm.AlertSource, mm.T


class FallbackTests(unittest.TestCase):
    def test_behavioral_without_auth_evidence_is_not_brute_force(self):
        for r in ("Shell Network Activity", "Identity: pass_the_hash_indicator", "Behavioral anomaly: Unexpected ptrace"):
            self.assertNotEqual(mm.map_alert(source=AS.BEHAVIORAL_AI, reason=r), T.BRUTE_FORCE, r)

    def test_unexplained_behavioral_alert_is_unknown(self):
        self.assertEqual(mm.map_alert(source=AS.BEHAVIORAL_AI, reason="zzz nothing recognisable"), T.UNKNOWN)

    def test_real_auth_failures_still_map_to_brute_force(self):
        for r in ("auth failure burst", "Failed password for invalid user root", "brute force from 10.0.0.9"):
            self.assertEqual(mm.map_alert(source=AS.BEHAVIORAL_AI, reason=r), T.BRUTE_FORCE, r)

    def test_other_sources_keep_their_defaults(self):
        self.assertEqual(mm.map_alert(source=AS.DECEPTION, reason=""), T.HONEYPOT_HIT)


if __name__ == "__main__":
    unittest.main()
