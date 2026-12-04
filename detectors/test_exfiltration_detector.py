import time
import unittest

import exfiltration_detector as xd


def ev(t, f, pid=10, m="m1", comm="cp"):
    return {"type": t, "file": f, "pid": pid, "machine_id": m, "comm": comm}


class T(unittest.TestCase):
    def burst(self, det, t, n, base=0.0, step=0.1, prefix="/data/f", **kw):
        out = []
        for i in range(n):
            a = det.check_event(ev(t, "%s%d" % (prefix, i), **kw), now=base + i * step)
            if a:
                out.append(a)
        return out

    def test_agent_type_names_alert(self):
        for t in ("open", "read", "write"):
            self.assertEqual(len(self.burst(xd.ExfiltrationDetector(), t, 60)), 1, t)

    def test_legacy_type_names_alert(self):
        for t in ("file_open", "file_read", "file_write"):
            self.assertEqual(len(self.burst(xd.ExfiltrationDetector(), t, 60)), 1, t)

    def test_other_types_ignored(self):
        for t in ("rename", "unlink", "connect", "exec"):
            self.assertEqual(self.burst(xd.ExfiltrationDetector(), t, 200), [], t)

    def test_same_file_repeated_is_quiet(self):
        d = xd.ExfiltrationDetector()
        out = [d.check_event(ev("read", "/var/log/syslog"), now=i * 0.01) for i in range(5000)]
        self.assertEqual([a for a in out if a], [])

    def test_below_threshold_quiet(self):
        self.assertEqual(self.burst(xd.ExfiltrationDetector(), "read", 49), [])

    def test_sensitive_is_critical(self):
        d = xd.ExfiltrationDetector()
        out = []
        for i in range(5):
            a = d.check_event(ev("read", "/home/u/finance/q%d.sql" % i), now=i)
            if a:
                out.append(a)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "critical")

    def test_one_alert_per_window_then_again(self):
        d = xd.ExfiltrationDetector()
        self.assertEqual(len(self.burst(d, "read", 200, base=0.0, step=0.1)), 1)
        later = self.burst(d, "read", 60, base=500.0, step=0.1, prefix="/other/f")
        self.assertEqual(len(later), 1)

    def test_window_expiry(self):
        d = xd.ExfiltrationDetector()
        out = [d.check_event(ev("read", "/d/f%d" % i), now=i * 5.0) for i in range(200)]   # 12 files/min
        self.assertEqual([a for a in out if a], [])

    def test_machines_do_not_mix(self):
        d = xd.ExfiltrationDetector()
        out = []
        for i in range(60):
            for m in ("a", "b"):
                x = d.check_event(ev("read", "/d/%s%d" % (m, i), m=m), now=i * 0.1)
                if x:
                    out.append(m)
        self.assertEqual(sorted(out), ["a", "b"])
        d2 = xd.ExfiltrationDetector()
        out2 = []
        for i in range(60):   # same pid, 30 distinct files per machine: neither alone reaches 50
            for m in ("a", "b"):
                if i < 30:
                    x = d2.check_event(ev("read", "/d/%s%d" % (m, i), m=m), now=i * 0.1)
                    if x:
                        out2.append(m)
        self.assertEqual(out2, [])

    def test_memory_is_bounded(self):
        d = xd.ExfiltrationDetector()
        for p in range(xd.MAX_PIDS + 500):
            d.check_event(ev("read", "/f", pid=p), now=1.0)
        self.assertLessEqual(len(d._state), xd.MAX_PIDS)
        d2 = xd.ExfiltrationDetector()
        for i in range(xd.MAX_PATHS_PER_PID * 3):
            d2.check_event(ev("read", "/x/%d" % i, pid=1), now=1000.0 + i * 0.001)
        self.assertLessEqual(len(d2._state[("m1", 1)][0]), xd.MAX_PATHS_PER_PID)

    def test_speed_one_busy_process(self):
        d = xd.ExfiltrationDetector()
        t0 = time.time()
        for i in range(200000):
            d.check_event(ev("read", "/d/%d" % (i % 30)), now=i * 0.0001)
        self.assertLess(time.time() - t0, 5.0)


if __name__ == "__main__":
    unittest.main()
