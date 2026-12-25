import os, tempfile, time, unittest
import liveness


class T(unittest.TestCase):
    def setUp(self):
        self.p = os.path.join(tempfile.mkdtemp(), "alive")
        liveness.PATH = self.p; liveness._last = 0.0

    def test_missing_file_is_unhealthy(self):
        self.assertFalse(liveness.check(path=self.p))

    def test_beat_makes_it_healthy_and_stale_makes_it_unhealthy(self):
        liveness.beat(now=100.0)
        self.assertTrue(liveness.check(path=self.p))
        old = time.time() - 500
        os.utime(self.p, (old, old))
        self.assertFalse(liveness.check(path=self.p))
        self.assertTrue(liveness.check(max_age=1000, path=self.p))

    def test_beat_is_rate_limited_and_never_raises(self):
        liveness.beat(now=100.0); m1 = os.path.getmtime(self.p)
        old = time.time() - 50; os.utime(self.p, (old, old))
        liveness.beat(now=100.5)                       # within 1 s: no write
        self.assertLess(os.path.getmtime(self.p), m1)
        liveness.PATH = "/nonexistent-dir/x/alive"; liveness._last = 0.0
        liveness.beat(now=500.0)                       # unwritable path: silently ignored


if __name__ == "__main__":
    unittest.main()
