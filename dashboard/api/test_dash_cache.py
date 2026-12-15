import threading, unittest
import dash_cache as d


class Clock:
    t = 0.0

    def now(self):
        return self.t


class DashCache(unittest.TestCase):
    def setUp(self):
        self.c, self.l, self.k, self.n = {}, threading.Lock(), Clock(), [0]

    def run_(self, fn, key="a", ttl=2.0):
        return d.cached(self.c, self.l, key, ttl, fn, retry_delay=0, now=self.k.now, sleep=lambda s: None)

    def counting(self, results):
        def fn():
            self.n[0] += 1
            r = results[min(self.n[0], len(results)) - 1]
            if isinstance(r, Exception):
                raise r
            return r
        return fn

    def test_hit_within_ttl(self):
        fn = self.counting(["v1", "v2"])
        self.assertEqual(self.run_(fn), "v1")
        self.k.t = 1.0
        self.assertEqual(self.run_(fn), "v1")
        self.assertEqual(self.n[0], 1)

    def test_refetch_after_ttl(self):
        fn = self.counting(["v1", "v2"])
        self.run_(fn); self.k.t = 3.0
        self.assertEqual(self.run_(fn), "v2")

    def test_one_retry_then_ok(self):
        self.assertEqual(self.run_(self.counting([OSError("x"), "v"])), "v")
        self.assertEqual(self.n[0], 2)

    def test_recent_value_served_when_both_tries_fail(self):
        self.run_(self.counting(["old"])); self.k.t = 10.0
        self.assertEqual(self.run_(self.counting([OSError("a"), OSError("b")])), "old")

    def test_too_old_value_is_not_served(self):
        self.run_(self.counting(["old"])); self.k.t = 500.0
        with self.assertRaises(OSError):
            self.run_(self.counting([OSError("a"), OSError("b")]))

    def test_no_value_raises_after_two_tries(self):
        fn = self.counting([OSError("a"), OSError("b")])
        with self.assertRaises(OSError):
            self.run_(fn)
        self.assertEqual(self.n[0], 2)

    def test_keys_are_separate(self):
        self.run_(self.counting(["t1 data"]), key=("alerts", 100, "t1"))
        self.k.t = 10.0
        with self.assertRaises(OSError):
            self.run_(self.counting([OSError("a"), OSError("b")]), key=("alerts", 100, "t2"))


if __name__ == "__main__":
    unittest.main()
