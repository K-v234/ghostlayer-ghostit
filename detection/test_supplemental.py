import os, sys, threading, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from supplemental import SupplementalPoller


class Fake:
    """Stands in for the pipeline. Counts calls; can fail or block."""
    def __init__(self):
        self.auth, self.opens, self.max_id, self.calls = [], {"/tmp/": [], "/dev/shm/": []}, 100, 0
        self.fail = False
        self.block = None
    def __call__(self, url, timeout):
        self.calls += 1
        if self.block:
            self.block.wait(5)
        if self.fail:
            raise TimeoutError("timed out")
        if "limit=1&offset=0" in url:
            return {"events": [{"id": self.max_id}]}
        if "file-opens" in url:
            p = "/tmp/" if "path_prefix=/tmp/" in url else "/dev/shm/"
            return {"events": list(self.opens[p])}
        if "auth_failure" in url:
            return {"events": list(self.auth)}
        return {}


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def mk(fake, clock=None, **kw):
    return SupplementalPoller("http://x", get=fake, clock=clock or Clock(), floor=kw.pop("floor", 10), **kw)


class T(unittest.TestCase):
    def test_each_event_delivered_exactly_once(self):
        f = Fake(); f.auth = [{"id": 50 + i} for i in range(5)]
        p = mk(f)
        p.poll_once(); first = p.drain()
        p.poll_once(); p.poll_once(); again = p.drain()
        self.assertEqual(sorted(e["id"] for e in first), [50, 51, 52, 53, 54])
        self.assertEqual(again, [])                       # old code re-delivered these every cycle
    def test_new_events_still_arrive(self):
        f = Fake(); f.auth = [{"id": 50}]
        p = mk(f); p.poll_once(); p.drain()
        f.auth = [{"id": 50}, {"id": 51}]
        p.poll_once()
        self.assertEqual([e["id"] for e in p.drain()], [51])
    def test_filters_match_the_old_behaviour(self):
        f = Fake(); f.max_id = 50000
        f.auth = [{"id": 5}, {"id": 11}]                  # floor=10: id 5 is old
        f.opens["/tmp/"] = [{"id": 39999}, {"id": 40001}] # older than max_seen-10000 is ignored
        p = mk(f); p.poll_once()
        ids = sorted(e["id"] for e in p.drain())
        self.assertEqual(ids, [11, 40001])
    def test_max_seen_id_tracks_probe(self):
        f = Fake(); f.max_id = 777
        p = mk(f); p.poll_once()
        self.assertEqual(p.max_seen_id, 777)
    def test_breaker_opens_then_recovers(self):
        f = Fake(); f.fail = True; c = Clock()
        p = mk(f, c, breaker_fails=3, breaker_cooldown=30)
        p.poll_once()
        self.assertTrue(p.degraded)
        n = f.calls
        for _ in range(5):
            p.poll_once()
        self.assertEqual(f.calls, n)                      # no calls while open
        c.t += 31; f.fail = False; f.auth = [{"id": 99}]
        p.poll_once()
        self.assertFalse(p.degraded)
        self.assertEqual([e["id"] for e in p.drain()], [99])
        self.assertEqual(p.stats["breaker_opens"], 1)
    def test_scattered_failures_do_not_open_the_breaker(self):
        f = Fake(); n = {"i": 0}; orig = f.__call__
        def alternating(url, t):
            n["i"] += 1
            if n["i"] % 2 == 0: raise TimeoutError("x")
            return orig(url, t)
        p = mk(alternating, breaker_fails=3)
        for _ in range(10):
            p.poll_once()
        self.assertFalse(p.degraded)
        self.assertEqual(p.stats["breaker_opens"], 0)
    def test_one_failing_call_does_not_hide_the_others(self):
        f = Fake(); f.auth = [{"id": 60}]
        orig = f.__call__
        def flaky(url, t):
            if "file-opens" in url: raise TimeoutError("x")
            return orig(url, t)
        p = mk(flaky, breaker_fails=10); p.poll_once()
        self.assertEqual([e["id"] for e in p.drain()], [60])
        self.assertEqual(p.stats["call_failures"], 2)
    def test_drain_never_waits_for_the_network(self):
        f = Fake(); f.block = threading.Event()
        p = SupplementalPoller("http://x", get=f, floor=0, interval=0.01)
        p.start(); time.sleep(0.1)                        # poller thread is now stuck inside a call
        t0 = time.monotonic(); r = p.drain(); dt = time.monotonic() - t0
        f.block.set(); p.stop()
        self.assertEqual(r, [])
        self.assertLess(dt, 0.05)
    def test_queue_is_bounded_and_counts_drops(self):
        f = Fake(); f.auth = [{"id": 20 + i} for i in range(50)]
        p = mk(f, queue_cap=10); p.poll_once()
        self.assertEqual(len(p.drain()), 10)
        self.assertEqual(p.stats["dropped"], 40)
    def test_seen_memory_is_bounded(self):
        f = Fake(); p = mk(f, seen_cap=100)
        for i in range(500):
            p._accept({"id": 1000 + i})
        self.assertLessEqual(len(p._seen), 100)
    def test_thread_runs_and_stops(self):
        f = Fake(); f.auth = [{"id": 70}]
        p = SupplementalPoller("http://x", get=f, floor=0, interval=0.01)
        p.start(); time.sleep(0.2); p.stop()
        self.assertEqual([e["id"] for e in p.drain()], [70])


if __name__ == "__main__":
    unittest.main()
