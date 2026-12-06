import types
import unittest

import ransomware_lane as rl

SENS = ["/home/u/lab/passwords.txt", "/home/u/lab/credentials.json", "/home/u/lab/.env", "/home/u/lab/id_rsa",
        "/home/u/lab/dump.sql", "/home/u/lab/customer_list.csv"]


def ev(t, f, pid=4242, comm="python3", m="m1"):
    return {"type": t, "file": f, "pid": pid, "comm": comm, "machine_id": m, "customer_id": "c1", "ts": 1}


class Fake:
    def __init__(self, out): self.out, self.calls = out, 0
    def check_event(self, e, now=None):
        self.calls += 1
        return self.out


XF = types.SimpleNamespace(severity="critical", distinct_files=6, window_sec=60, comm="evil", pid=4242, sample_files=SENS[:3])


class T(unittest.TestCase):
    def test_non_file_types_skip_detector(self):
        d = Fake(XF)
        self.assertIsNone(rl.handle_exfil(ev("rename", "/x"), d, lambda a: None))
        self.assertIsNone(rl.handle_exfil(ev("exec", "/x"), d, lambda a: None))
        self.assertEqual(d.calls, 0)

    def test_alert_shape(self):
        out = []
        a = rl.handle_exfil(ev("open", SENS[0]), Fake(XF), out.append, now=100.0)
        self.assertEqual(out, [a])
        self.assertEqual((a["type"], a["comm"], a["pid"], a["machine_id"], a["customer_id"]), ("detection", "detection:C20_EXFILTRATION", 4242, "m1", "c1"))
        self.assertTrue(a["alert"])
        self.assertEqual(a["score"], 100)
        self.assertIn("C20_EXFILTRATION", a["reasons"])
        self.assertIn("Sensitive file access: 3 sensitive files in 60s", a["reasons"])
        self.assertIn("severity:critical", a["reasons"])
        self.assertIn("confidence:90", a["reasons"])

    def test_no_hit_publishes_nothing(self):
        out = []
        self.assertIsNone(rl.handle_exfil(ev("open", "/h/a"), Fake(None), out.append))
        self.assertEqual(out, [])

    def test_real_detector_sensitive_burst_alerts_once(self):
        det = rl.ExfiltrationDetector()
        out = []
        for i, p in enumerate(SENS):
            rl.handle_exfil(ev("open", p), det, out.append, now=1000.0 + i * 0.1)
        for i, p in enumerate(SENS):
            rl.handle_exfil(ev("read", p), det, out.append, now=1001.0 + i * 0.1)
        self.assertEqual(len(out), 1)
        self.assertIn("severity:critical", out[0]["reasons"])

    def test_real_detector_three_sensitive_quiet(self):
        det = rl.ExfiltrationDetector()
        out = []
        for i, p in enumerate(SENS[:3] * 3):
            rl.handle_exfil(ev("read", p), det, out.append, now=1000.0 + i * 0.1)
        self.assertEqual(out, [])

    def test_real_detector_ordinary_files_quiet(self):
        det = rl.ExfiltrationDetector()
        out = []
        for i in range(40):
            rl.handle_exfil(ev("read", "/home/u/lab/ordinary/notes_%d.txt" % i), det, out.append, now=1000.0 + i * 0.1)
        self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()
