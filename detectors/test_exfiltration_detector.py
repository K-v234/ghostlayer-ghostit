import os
import time
import unittest

import exfiltration_detector as xd


def D(**kw):
    kw.setdefault("bulk_alert", True)
    kw.setdefault("min_files", 50)
    return xd.ExfiltrationDetector(**kw)


def ev(t, f, pid=10, m="m1", comm="cp"):
    return {"type": t, "file": f, "pid": pid, "machine_id": m, "comm": comm}


def burst(det, t, n, base=0.0, step=0.1, prefix="/data/f", **kw):
    out = []
    for i in range(n):
        a = det.check_event(ev(t, "%s%d" % (prefix, i), **kw), now=base + i * step)
        if a:
            out.append(a)
    return out


class T(unittest.TestCase):
    def test_agent_and_legacy_type_names(self):
        for t in ("open", "read", "write", "file_open", "file_read", "file_write"):
            self.assertEqual(len(burst(D(), t, 60)), 1, t)

    def test_other_types_ignored(self):
        for t in ("rename", "unlink", "connect", "exec"):
            self.assertEqual(burst(D(), t, 200), [], t)

    def test_bulk_off_by_default(self):
        self.assertEqual(burst(xd.ExfiltrationDetector(bulk_alert=False, min_files=50), "read", 500), [])
        self.assertFalse(xd.ExfiltrationDetector()._bulk)           # env default
        self.assertEqual(xd.ExfiltrationDetector()._min_files, 300)

    def test_default_threshold_is_300(self):
        d = xd.ExfiltrationDetector(bulk_alert=True)
        self.assertEqual(burst(d, "read", 299, step=0.01), [])
        self.assertEqual(len(burst(xd.ExfiltrationDetector(bulk_alert=True), "read", 300, step=0.01)), 1)

    def test_same_file_repeated_is_quiet(self):
        d = D()
        out = [d.check_event(ev("read", "/var/log/syslog"), now=i * 0.01) for i in range(5000)]
        self.assertEqual([a for a in out if a], [])

    def test_system_paths_not_counted(self):
        self.assertEqual(burst(D(), "read", 500, prefix="/usr/lib/x"), [])
        self.assertEqual(burst(D(), "read", 500, prefix="/etc/brltty/x"), [])
        self.assertEqual(burst(D(), "read", 500, prefix="/var/lib/docker/overlay2/x"), [])

    def test_infra_comms_ignored(self):
        for c in ("dockerd", "containerd-shim", "systemd"):
            self.assertEqual(burst(D(), "read", 500, comm=c), [], c)

    def test_sensitive_is_critical(self):
        d = D(bulk_alert=False)
        out = [d.check_event(ev("read", "/home/u/finance/q%d.sql" % i), now=i) for i in range(5)]
        out = [a for a in out if a]
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "critical")

    def test_shadow_counts_but_system_certs_do_not(self):
        d = D(bulk_alert=False)
        certs = [d.check_event(ev("read", "/etc/ssl/certs/c%d.pem" % i), now=i) for i in range(20)]
        self.assertEqual([a for a in certs if a], [])
        d2 = D(bulk_alert=False)
        out = [d2.check_event(ev("read", "/etc/shadow"), now=i) for i in range(10)]
        self.assertEqual([a for a in out if a], [])                  # one distinct file only

    def test_many_pids_one_comm_one_alert(self):
        d = D()
        out = []
        for p in range(25):
            out += burst(d, "read", 60, base=p * 0.01, pid=1000 + p, prefix="/data/p%d_" % p)
        self.assertEqual(len(out), 1)

    def test_other_comm_still_alerts(self):
        d = D()
        a = burst(d, "read", 60, comm="tar")
        b = burst(d, "read", 60, comm="cp", pid=11, prefix="/data/g")
        self.assertEqual((len(a), len(b)), (1, 1))

    def test_one_alert_per_window_then_again(self):
        d = D()
        self.assertEqual(len(burst(d, "read", 200, base=0.0, step=0.1)), 1)
        self.assertEqual(len(burst(d, "read", 60, base=500.0, step=0.1, prefix="/other/f")), 1)

    def test_window_expiry(self):
        d = D()
        out = [d.check_event(ev("read", "/d/f%d" % i), now=i * 5.0) for i in range(200)]
        self.assertEqual([a for a in out if a], [])

    def test_machines_do_not_mix(self):
        d = D()
        out = []
        for i in range(60):
            for m in ("a", "b"):
                x = d.check_event(ev("read", "/d/%s%d" % (m, i), m=m), now=i * 0.1)
                if x:
                    out.append(m)
        self.assertEqual(sorted(out), ["a", "b"])

    def test_memory_is_bounded(self):
        d = D()
        for p in range(xd.MAX_PIDS + 500):
            d.check_event(ev("read", "/f", pid=p, comm="c%d" % p), now=1.0)
        self.assertLessEqual(len(d._state), xd.MAX_PIDS)
        self.assertLessEqual(len(d._comm_last), xd.MAX_PIDS)
        d2 = D(min_files=10 ** 9)
        for i in range(xd.MAX_PATHS_PER_PID * 3):
            d2.check_event(ev("read", "/x/%d" % i, pid=1), now=1000.0 + i * 0.001)
        self.assertLessEqual(len(d2._state[("m1", 1)][0]), xd.MAX_PATHS_PER_PID)

    def test_speed_one_busy_process(self):
        d = D()
        t0 = time.time()
        for i in range(200000):
            d.check_event(ev("read", "/d/%d" % (i % 30)), now=i * 0.0001)
        self.assertLess(time.time() - t0, 5.0)


if __name__ == "__main__":
    unittest.main()
