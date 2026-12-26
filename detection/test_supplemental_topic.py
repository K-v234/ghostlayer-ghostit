import json, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from supplemental import SupplementalTopicReader


class Msg:
    def __init__(self, value, partition=0, offset=0, err=None):
        self._v, self._p, self._o, self._e = value, partition, offset, err
    def value(self): return self._v
    def partition(self): return self._p
    def offset(self): return self._o
    def error(self): return self._e


class FakeConsumer:
    def __init__(self, msgs): self.msgs = list(msgs); self.commits = []
    def commit(self, offsets=None, asynchronous=False): self.commits.append(list(offsets))
    def poll(self, t):
        return self.msgs.pop(0) if self.msgs else None


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


def ev(i, path="/tmp/x", **kw):
    d = {"event_uuid": "u%d" % i, "type": "open", "file": path, "pid": 7, "comm": "bash"}
    d.update(kw)
    return json.dumps(d).encode()


def mk(msgs, clock=None, **kw):
    c = FakeConsumer(msgs)
    return SupplementalTopicReader(lambda: c, "t", clock=clock or Clock(), **kw), c


class T(unittest.TestCase):
    def test_each_event_delivered_once_with_stable_ids(self):
        r, _ = mk([Msg(ev(1), 0, 10), Msg(ev(2), 0, 11)])
        r.poll_once()
        out = r.drain()
        self.assertEqual([e["event_uuid"] for e in out], ["u1", "u2"])
        self.assertEqual([e["id"] for e in out], [10, 11])
        r.poll_once()
        self.assertEqual(r.drain(), [])

    def test_a_reproduced_copy_is_dropped(self):
        r, _ = mk([Msg(ev(1), 0, 10), Msg(ev(1), 0, 12)])
        r.poll_once()
        self.assertEqual(len(r.drain()), 1)
        self.assertEqual(r.stats["duplicates"], 1)

    def test_events_without_uuid_dedupe_on_machine_pid_ts_file(self):
        a = json.dumps({"machine_id": "m", "pid": 1, "ts": 5, "file": "/tmp/a"}).encode()
        r, _ = mk([Msg(a, 0, 1), Msg(a, 0, 2)])
        r.poll_once()
        self.assertEqual(len(r.drain()), 1)

    def test_malformed_records_are_counted_and_skipped(self):
        r, _ = mk([Msg(b"not json", 0, 1), Msg(b"[1,2]", 0, 2), Msg(ev(3), 0, 3)])
        r.poll_once()
        self.assertEqual(len(r.drain()), 1)
        self.assertEqual(r.stats["malformed"], 2)

    def test_partition_gives_distinct_ids(self):
        r, _ = mk([Msg(ev(1), 0, 5), Msg(ev(2), 1, 5)])
        r.poll_once()
        ids = [e["id"] for e in r.drain()]
        self.assertEqual(len(set(ids)), 2)

    def test_consumer_errors_open_the_breaker_then_recover(self):
        clk = Clock()
        r, c = mk([Msg(None, 0, 0, err="broker transport failure")] * 3, clock=clk)
        for _ in range(3):
            r.poll_once()
        self.assertTrue(r.degraded)
        self.assertEqual(r.stats["breaker_opens"], 1)
        c2 = FakeConsumer([Msg(ev(9), 0, 1)])
        r._factory = lambda: c2
        r.poll_once()
        self.assertEqual(r.drain(), [])
        clk.t += 31
        r.poll_once()
        self.assertEqual([e["event_uuid"] for e in r.drain()], ["u9"])

    def test_factory_failure_counts_and_does_not_raise(self):
        def boom(): raise RuntimeError("no broker")
        r = SupplementalTopicReader(boom, "t", clock=Clock())
        for _ in range(3):
            r.poll_once()
        self.assertTrue(r.degraded)

    def test_queue_is_bounded_and_counts_drops(self):
        r, _ = mk([Msg(ev(i), 0, i) for i in range(20)], queue_cap=5)
        r.poll_once()
        self.assertEqual(len(r.drain()), 5)
        self.assertEqual(r.stats["dropped"], 15)

    def test_drain_never_touches_the_consumer(self):
        r, c = mk([Msg(ev(1), 0, 1)])
        self.assertEqual(r.drain(), [])
        self.assertEqual(len(c.msgs), 1)


class Commit(unittest.TestCase):
    def mk(self, msgs, **kw):
        c = FakeConsumer(msgs)
        return SupplementalTopicReader(lambda: c, "t", clock=Clock(), tp_factory=lambda t, p, o: (t, p, o), **kw), c

    def test_nothing_is_committed_for_events_still_waiting_in_the_queue(self):
        r, c = self.mk([Msg(ev(1), 0, 10), Msg(ev(2), 0, 11)])
        r.poll_once(); r.poll_once()
        self.assertEqual(c.commits, [])           # queued, never taken by the engine: must be re-read after a crash

    def test_offsets_are_committed_after_the_engine_took_the_events(self):
        r, c = self.mk([Msg(ev(1), 0, 10), Msg(ev(2), 1, 7)])
        r.poll_once(); self.assertEqual(len(r.drain()), 2)
        r.confirm()
        r.poll_once()
        self.assertEqual(sorted(c.commits[0]), [("t", 0, 11), ("t", 1, 8)])
        r.poll_once(); self.assertEqual(len(c.commits), 1)  # not repeated

    def test_an_event_queued_after_the_drain_is_not_covered_by_the_commit(self):
        r, c = self.mk([Msg(ev(1), 0, 10)])
        r.poll_once(); r.drain(); r.confirm()
        c.msgs.append(Msg(ev(2), 0, 11)); r.poll_once()   # commits the first, then reads the second
        self.assertEqual(c.commits, [[("t", 0, 11)]])
        self.assertEqual(len(r._out), 1)

    def test_duplicates_and_garbage_still_advance_the_offset(self):
        r, c = self.mk([Msg(b"nope", 0, 5), Msg(ev(1), 0, 6), Msg(ev(1), 0, 7)])
        r.poll_once(); r.drain(); r.confirm(); r.poll_once()
        self.assertEqual(c.commits[0], [("t", 0, 8)])

    def test_nothing_is_committed_until_the_engine_confirms_the_cycle(self):
        r, c = self.mk([Msg(ev(1), 0, 10)])
        r.poll_once(); self.assertEqual(len(r.drain()), 1)
        r.poll_once(); r.poll_once()
        self.assertEqual(c.commits, [])           # drained and being analysed: a crash now must re-read it

    def test_a_failed_cycle_never_confirms_so_a_restart_re_reads(self):
        r, c = self.mk([Msg(ev(1), 0, 10)])
        r.poll_once(); r.drain()                  # engine takes it, then the cycle raises: confirm() is not called
        r.poll_once()
        self.assertEqual(c.commits, [])
        r2, c2 = self.mk([Msg(ev(1), 0, 10)])     # the restarted reader starts from the last COMMITTED offset (none): reads it again
        r2.poll_once()
        self.assertEqual(len(r2.drain()), 1)

    def test_a_later_drain_does_not_confirm_an_earlier_unconfirmed_batch_by_itself(self):
        r, c = self.mk([Msg(ev(1), 0, 10)])
        r.poll_once(); r.drain(); r.confirm()
        c.msgs.append(Msg(ev(2), 0, 11)); r.poll_once(); r.drain()   # second batch handed, not confirmed
        r.poll_once()
        self.assertEqual(c.commits, [[("t", 0, 11)]])               # only the first batch's offset


if __name__ == "__main__":
    unittest.main()
