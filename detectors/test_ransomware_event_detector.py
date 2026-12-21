import unittest
from detectors.ransomware_event_detector import EventRansomwareDetector


def ev(t, path, pid=100, comm="python3", machine="m1"):
    return {"type": t, "file": path, "pid": pid, "comm": comm, "machine_id": machine}


def encrypt(det, n, ext=".locked", pid=100, t0=1000.0, step=0.01, machine="m1"):
    alerts = []
    for i in range(n):
        base = "/home/u/docs/f%04d.txt" % i
        now = t0 + i * step
        det.check_event(ev("write", base, pid, machine=machine), now)
        a = det.check_event(ev("rename", base + ext, pid, machine=machine), now + step / 2)
        if a: alerts.append(a)
    return alerts


class T(unittest.TestCase):
    def test_known_ransom_extension_fires_once(self):
        a = encrypt(EventRansomwareDetector(), 200)
        self.assertEqual(len(a), 1); self.assertGreaterEqual(a[0].files, 25); self.assertEqual(a[0].severity, "critical")

    def test_unknown_extension_after_write_is_caught(self):
        a = encrypt(EventRansomwareDetector(), 100, ext=".x7q9z")
        self.assertEqual(len(a), 1); self.assertEqual(a[0].known_extension, 0); self.assertGreaterEqual(a[0].appended_extension, 25)

    def test_renames_without_a_preceding_write_do_not_fire(self):   # logrotate / mv style
        d = EventRansomwareDetector()
        out = [d.check_event(ev("rename", "/var/log/app%03d.log.1" % i, comm="logrotate"), 1000 + i * 0.01) for i in range(300)]
        self.assertTrue(all(x is None for x in out))

    def test_writes_only_do_not_fire(self):                          # tar extract / build
        d = EventRansomwareDetector()
        out = [d.check_event(ev("write", "/tmp/x/f%04d" % i, comm="tar"), 1000 + i * 0.01) for i in range(500)]
        self.assertTrue(all(x is None for x in out))

    def test_below_threshold_does_not_fire(self):
        self.assertEqual(encrypt(EventRansomwareDetector(), 24), [])

    def test_processes_and_machines_do_not_pool(self):
        d = EventRansomwareDetector(); out = []
        for i in range(40):
            for pid, m in ((1, "a"), (2, "a"), (1, "b")):
                base = "/d/f%03d.txt" % i
                d.check_event(ev("write", base, pid, machine=m), 1000 + i * 0.01)
                r = d.check_event(ev("rename", base + ".locked", pid, machine=m), 1000 + i * 0.01 + 0.001)
                if r and i < 24: out.append(r)
        self.assertEqual(out, [])

    def test_spread_beyond_the_window_does_not_fire(self):
        self.assertEqual(encrypt(EventRansomwareDetector(window_sec=30), 60, step=2.0), [])  # 120 s for 60 files: <=15 per 30 s

    def test_cooldown_and_state_stay_bounded(self):
        d = EventRansomwareDetector()
        self.assertEqual(len(encrypt(d, 400, t0=1000.0)), 1)                       # one alert, not one per rename
        self.assertEqual(len(encrypt(d, 400, t0=1065.0, pid=100)), 1)              # after the cooldown it can alert again
        for pid in range(6000):
            d.check_event(ev("write", "/t/f%d" % pid, pid=pid), 5000 + pid * 0.001)
        d.check_event(ev("write", "/t/z", pid=1), 9000.0)
        for i in range(1100): d.check_event(ev("write", "/t/g%d" % i, pid=7), 9100.0)
        self.assertLessEqual(len(d._seen), 2048 + 1100)


if __name__ == "__main__":
    unittest.main()


def _burst(det, ext_from, ext_to, n=40, sep="/"):
    alert = None
    for i in range(n):
        base = f"C:{sep}Users{sep}u{sep}Downloads{sep}f{i}{ext_from}" if sep == "\\" else f"/home/u/f{i}{ext_from}"
        ev = {"machine_id": "m", "pid": 7, "comm": "x"}
        det.check_event({**ev, "type": "file_write", "file": base}, now=1000.0 + i * 0.01)
        a = det.check_event({**ev, "type": "file_rename", "file": base + ext_to}, now=1000.0 + i * 0.01)
        alert = alert or a
    return alert


def test_backup_suffix_is_not_ransomware_linux_and_windows():
    from detectors.ransomware_event_detector import EventRansomwareDetector
    for sep in ("/", "\\"):
        assert _burst(EventRansomwareDetector(30, 25), ".cfg", ".bak", sep=sep) is None


def test_unknown_suffix_and_known_extension_still_alert_both_separators():
    from detectors.ransomware_event_detector import EventRansomwareDetector
    for sep in ("/", "\\"):
        assert _burst(EventRansomwareDetector(30, 25), ".txt", ".x7q2", sep=sep) is not None
        assert _burst(EventRansomwareDetector(30, 25), ".txt", ".locked", sep=sep) is not None


def _burst_ent(ext_to, ent, n=40):
    from detectors.ransomware_event_detector import EventRansomwareDetector
    det = EventRansomwareDetector(30, 25)
    alert = None
    for i in range(n):
        base = f"/home/u/f{i}.cfg"
        ev = {"machine_id": "m", "pid": 7, "comm": "x"}
        det.check_event({**ev, "type": "file_write", "file": base}, now=1000.0 + i * 0.01)
        rn = {**ev, "type": "file_rename", "file": base + ext_to}
        if ent is not None:
            rn["entropy"] = ent
        alert = alert or det.check_event(rn, now=1000.0 + i * 0.01)
    return alert


def test_high_entropy_under_a_backup_suffix_is_ransomware():
    assert _burst_ent(".bak", 7.95) is not None      # encrypted data hidden under .bak
    assert _burst_ent(".bak", 4.2) is None            # a real text backup
    assert _burst_ent(".bak", None) is None           # unknown content: benign suffix stays quiet


def test_unknown_suffix_needs_encrypted_looking_content_when_entropy_is_known():
    assert _burst_ent(".x7q2", 7.9) is not None
    assert _burst_ent(".x7q2", None) is not None      # unknown: earlier behaviour
    assert _burst_ent(".x7q2", 3.8) is None           # plain text renamed to an odd suffix


def test_known_ransom_extension_ignores_entropy():
    assert _burst_ent(".locked", 2.0) is not None
