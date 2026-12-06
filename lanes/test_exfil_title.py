import types
import unittest

import ransomware_lane as rl


def xf(sev, distinct, sample):
    return types.SimpleNamespace(severity=sev, distinct_files=distinct, window_sec=60, comm="c", pid=1, sample_files=sample)


class TitleTests(unittest.TestCase):
    def test_sensitive_alert_is_titled_by_sensitive_files(self):
        a = rl.build_exfil_alert(xf("critical", 590, ["a.env", "b.env", "c.env", "d.env", "e.env"]), {"ts": 1}, now=1.0)
        self.assertIn("Sensitive file access: 5 sensitive files in 60s", a["reasons"])
        self.assertIn("5 sensitive files", a["file"])
        self.assertNotIn("590", a["file"])

    def test_many_sensitive_files_are_shown_capped(self):
        a = rl.build_exfil_alert(xf("critical", 40, ["f%d.env" % i for i in range(10)]), {"ts": 1}, now=1.0)
        self.assertIn("Sensitive file access: 10+ sensitive files in 60s", a["reasons"])

    def test_bulk_alert_keeps_its_title(self):
        a = rl.build_exfil_alert(xf("high", 250, ["x"]), {"ts": 1}, now=1.0)
        self.assertIn("Bulk file access: 250 distinct files in 60s", a["reasons"])


if __name__ == "__main__":
    unittest.main()
