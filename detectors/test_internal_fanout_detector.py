import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import internal_fanout_detector as fd


def ev(daddr, dport=22, comm="python3", pid=100, host="vm1", typ="connect"):
    return {"type": typ, "comm": comm, "pid": pid, "machine_id": host, "daddr": daddr, "dport": dport}


def run(events, t0=1000.0, step=1.0, det=None):
    det = det or fd.InternalFanoutDetector()
    return det, [det.check_event(e, now=t0 + i * step) for i, e in enumerate(events)]


class FanoutTests(unittest.TestCase):
    def test_alert_on_third_distinct_private_peer(self):
        _, out = run([ev("10.0.0.1"), ev("10.0.0.2"), ev("10.0.0.3")])
        self.assertIsNone(out[0]); self.assertIsNone(out[1])
        self.assertEqual(out[2].peers, 3)
        self.assertEqual(out[2].severity, "high")
        self.assertEqual(out[2].ports, [22])

    def test_repeats_of_one_peer_do_not_count(self):
        _, out = run([ev("10.0.0.1")] * 6)
        self.assertTrue(all(o is None for o in out))

    def test_ignored_traffic(self):
        for e in (ev("10.0.0.1", dport=5432), ev("8.8.8.8"), ev("127.0.0.1"), ev("169.254.1.1"),
                  ev("10.0.0.1", comm="docker-proxy"), ev("10.0.0.1", typ="open"), ev("::1"), ev("")):
            _, out = run([e, dict(e, daddr="10.0.0.2" if e.get("daddr") else ""), dict(e, daddr="10.0.0.3" if e.get("daddr") else "")])
            self.assertTrue(all(o is None for o in out), e)

    def test_window_expiry(self):
        _, out = run([ev("10.0.0.1"), ev("10.0.0.2"), ev("10.0.0.3")], step=2000.0)
        self.assertTrue(all(o is None for o in out))

    def test_alert_once_per_window(self):
        _, out = run([ev("10.0.0.%d" % i) for i in range(1, 8)])
        self.assertEqual(len([o for o in out if o]), 1)

    def test_admin_client_is_medium(self):
        _, out = run([ev("10.0.0.1", comm="ssh"), ev("10.0.0.2", comm="ssh"), ev("10.0.0.3", comm="ssh")])
        self.assertEqual(out[2].severity, "medium")

    def test_separate_pids_and_machines(self):
        _, out = run([ev("10.0.0.1", pid=1), ev("10.0.0.2", pid=2), ev("10.0.0.3", host="vm2")])
        self.assertTrue(all(o is None for o in out))

    def test_memory_is_bounded(self):
        det = fd.InternalFanoutDetector()
        for i in range(fd.MAX_KEYS + 500):
            det.check_event(ev("10.0.0.1", pid=i + 1), now=1000.0)
        self.assertLessEqual(len(det._state), fd.MAX_KEYS)


if __name__ == "__main__":
    unittest.main()
