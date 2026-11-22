from topic_source import TopicSource


class TP:
    def __init__(self, topic, partition, offset=-1001):
        self.topic, self.partition, self.offset = topic, partition, offset


class FakeConsumer:
    def __init__(self, topic, pos, hi):
        self.topic, self.pos, self.hi = topic, pos, hi
        self.seeks, self.commits = [], []

    def assignment(self): return [TP(self.topic, 0)]
    def position(self, tps): return [TP(self.topic, 0, self.pos)]
    def get_watermark_offsets(self, tp, cached=False): return (0, self.hi)
    def seek(self, tp): self.seeks.append(tp.offset); self.pos = tp.offset
    def commit(self, offsets=None, asynchronous=False): self.commits.append(offsets)
    def consume(self, num_messages, timeout): return []
    def close(self): pass


def make(std, crit, max_lag=1000):
    return TopicSource([("critical", crit), ("standard", std)], max_lag=max_lag, lag_check_s=0)


def test_standard_lane_far_behind_jumps_to_newest_and_commits():
    std, crit = FakeConsumer("s", 100, 900_000), FakeConsumer("c", 10, 5_000)
    src = make(std, crit)
    src.fetch_events()
    assert std.seeks == [900_000] and std.commits[0][0].offset == 900_000
    assert src.stats["shed"] == 899_900


def test_critical_lane_is_never_skipped_even_if_far_behind():
    std, crit = FakeConsumer("s", 100, 150), FakeConsumer("c", 10, 5_000_000)
    src = make(std, crit)
    src.fetch_events()
    assert crit.seeks == [] and crit.commits == []
    assert std.seeks == [] and src.stats["shed"] == 0


def test_small_lag_and_unstarted_consumers_are_left_alone():
    std, crit = FakeConsumer("s", 100, 600), FakeConsumer("c", 0, 1)
    src = make(std, crit)
    src.fetch_events()
    assert std.seeks == []
    std2 = FakeConsumer("s", -1001, 10_000_000)   # no position yet
    make(std2, crit).fetch_events()
    assert std2.seeks == []


class Msg:
    def error(self): return None
    def value(self): return b""


def test_busy_critical_lane_cannot_starve_the_standard_lag_check():
    std, crit = FakeConsumer("s", 100, 900_000), FakeConsumer("c", 10, 5_000)
    crit.consume = lambda num_messages, timeout: [Msg()] * num_messages   # fills the whole batch
    src = make(std, crit)
    src.fetch_events()
    assert std.seeks == [900_000], "standard lane was never checked"
