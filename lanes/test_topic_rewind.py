"""WI-PL-03: a failed analysis cycle must not commit its batch; the batch is re-read (bounded), a good cycle commits as before."""
import unittest
import ingest_pb2 as pb
from topic_source import TopicSource
from test_lanes import make_event


class M:
    def __init__(self, ev, off, topic="t", part=0):
        self._v, self._o, self._t, self._p = ev.SerializeToString(), off, topic, part
    def value(self): return self._v
    def error(self): return None
    def offset(self): return self._o
    def topic(self): return self._t
    def partition(self): return self._p


class Log:
    """A tiny partition log with a read position (an offset), commits and seek, like the Kafka consumer API the lane uses."""
    def __init__(self, msgs):
        self.msgs, self.pos, self.committed, self.seeks = msgs, msgs[0].offset(), msgs[0].offset(), []
    def consume(self, num_messages, timeout):
        out = [m for m in self.msgs if m.offset() >= self.pos][:num_messages]
        if out: self.pos = out[-1].offset() + 1
        return out
    def commit(self, asynchronous=False): self.committed = self.pos
    def seek(self, tp):
        off = tp.offset if hasattr(tp, "offset") else tp[2]      # the real confluent_kafka TopicPartition when it is installed
        self.pos = off; self.seeks.append(off)
    def close(self): pass


def make(n=3):
    return Log([M(make_event(i), i) for i in range(1, n + 1)])


class Rewind(unittest.TestCase):
    def test_good_cycle_commits_on_next_fetch_as_before(self):
        c = make(); s = TopicSource([("standard", c)])
        self.assertEqual(len(s.fetch_events()), 3)
        self.assertEqual(c.committed, 1)                  # not yet: analysis may still fail
        s.fetch_events()
        self.assertEqual(c.committed, 4)

    def test_failed_cycle_rereads_the_same_events_and_never_commits_them_unanalysed(self):
        c = make(); s = TopicSource([("standard", c)])
        first = s.fetch_events(); s.cycle_failed()
        self.assertEqual(c.committed, 1)
        second = s.fetch_events()
        self.assertEqual([e.event_id for e in second], [e.event_id for e in first])   # not dropped as duplicates
        self.assertEqual(s.stats["rewinds"], 1)
        s.fetch_events()                                   # second attempt succeeded -> next fetch commits
        self.assertEqual(c.committed, 4)

    def test_poison_batch_is_given_up_after_the_retry_limit(self):
        c = make(); s = TopicSource([("standard", c)]); s._max_retries = 2
        seen = 0
        for _ in range(10):
            got = s.fetch_events()
            if not got:
                break
            seen += 1
            s.cycle_failed()
        self.assertEqual(seen, 3)                          # first try + 2 retries, then given up
        s.fetch_events()
        self.assertEqual(c.committed, 4)                   # the lane moved on
        self.assertEqual(s.stats["abandoned"], 3)

    def test_rewind_goes_to_the_first_offset_of_the_batch_only(self):
        c = Log([M(make_event(i), 10 + i) for i in range(1, 5)]); s = TopicSource([("standard", c)], max_batch=2)
        s.fetch_events(); s.fetch_events()                 # batch 1 (offsets 11, 12) committed by the second fetch
        self.assertEqual(c.committed, 13)
        s.cycle_failed()
        self.assertEqual(c.seeks[-1], 13)               # back to the start of the batch in flight, not before


if __name__ == "__main__":
    unittest.main()
