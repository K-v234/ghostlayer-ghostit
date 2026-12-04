import types
import unittest

import ransomware_lane as rl


def ev(t, f, pid=4242, comm="evil", m="m1"):
    return {"type": t, "file": f, "pid": pid, "comm": comm, "machine_id": m, "customer_id": "c1", "ts": 1}


class Fake:
    def __init__(self, out): self.out, self.calls = out, 0
    def check_event(self, e, now=None):
        self.calls += 1
        return self.out


RW = types.SimpleNamespace(severity="critical", files=30, known_extension=True, appended_extension=".locked",
                           window_sec=30, comm="evil", pid=4242, sample_files=["/h/a.locked", "/h/b.locked"])


class T(unittest.TestCase):
    def test_non_write_types_skip_detector(self):
        d = Fake(RW)
        self.assertIsNone(rl.handle(ev("open", "/x"), d, lambda a: None))
        self.assertEqual(d.calls, 0)

    def test_hit_publishes_alert_shape(self):
        out = []
        a = rl.handle(ev("rename", "/h/a.locked"), Fake(RW), out.append, now=100.0)
        self.assertEqual(out, [a])
        self.assertEqual(a["type"], "detection")
        self.assertEqual(a["comm"], "detection:C15_EVT_RANSOMWARE")
        self.assertTrue(a["alert"])
        self.assertEqual(a["score"], 100)
        self.assertEqual(a["machine_id"], "m1")
        self.assertEqual(a["customer_id"], "c1")
        self.assertEqual(a["pid"], 4242)
        self.assertIn("C15_EVT_RANSOMWARE", a["reasons"])
        self.assertIn("confidence:95", a["reasons"])

    def test_no_hit_publishes_nothing(self):
        out = []
        self.assertIsNone(rl.handle(ev("write", "/h/a"), Fake(None), out.append))
        self.assertEqual(out, [])

    def test_real_detector_ransom_burst_alerts(self):
        det = rl.EventRansomwareDetector()
        out = []
        for i in range(60):
            now = 1000.0 + i * 0.1
            rl.handle(ev("write", "/h/f%d.txt" % i), det, out.append, now=now)
            rl.handle(ev("rename", "/h/f%d.txt.locked" % i), det, out.append, now=now)
        self.assertGreaterEqual(len(out), 1)
        self.assertLessEqual(len(out), 2)   # cooldown stops a flood

    def test_real_detector_benign_quiet(self):
        det = rl.EventRansomwareDetector()
        out = []
        for i in range(200):
            rl.handle(ev("write", "/h/log%d.txt" % i, comm="editor"), det, out.append, now=1000.0 + i * 0.1)
        rl.handle(ev("rename", "/h/a.txt", comm="editor"), det, out.append, now=1100.0)
        self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()
