"""Shed visibility: TopicSource.on_shed hook + rate-limited shed_alert(). Run: python3 detection/test_shed_alert.py"""
import os, sys, types
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detection")); sys.path.insert(0, os.path.join(ROOT, "lanes"))
ge = types.ModuleType("ghost_events")
class _D:
    def seen_before(self, _): return False
class _I:
    def next(self): return 1
ge.Deduper, ge.IdAllocator, ge.decode, ge.event_to_legacy = _D, _I, (lambda b: None), (lambda e, i: {})
sys.modules["ghost_events"] = ge
ck = types.ModuleType("confluent_kafka")
class TopicPartition:
    def __init__(self, t, p, o=0): self.topic, self.partition, self.offset = t, p, o
ck.TopicPartition = TopicPartition
sys.modules["confluent_kafka"] = ck
import topic_source, alert_publisher
ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1

class FakeC:
    def __init__(self, pos, hi): self.pos, self.hi, self.seeks, self.commits = pos, hi, [], 0
    def assignment(self): return [TopicPartition("ghost.events.v2", 2)]
    def position(self, tps): return [TopicPartition("t", 2, self.pos)]
    def get_watermark_offsets(self, tp, cached=False): return (0, self.hi)
    def seek(self, tp): self.seeks.append(tp.offset)
    def commit(self, offsets=None, asynchronous=False): self.commits += 1

# -- hook fires with lag/total/partition, once per shed
c = FakeC(100, 100100)
ts = topic_source.TopicSource([("standard", c)], max_lag=1000, lag_check_s=0)
calls = []
ts.on_shed = lambda lag, total, part: calls.append((lag, total, part))
ts._shed_if_lagging("standard", c)
check(calls == [(100000, 100000, 2)], "hook args %r" % calls)
check(ts.stats["shed"] == 100000 and c.seeks == [100100] and c.commits == 1, "shed behaviour unchanged")
# -- below the limit: no shed, no hook
c2 = FakeC(100, 600); t2 = topic_source.TopicSource([("standard", c2)], max_lag=1000, lag_check_s=0)
t2.on_shed = lambda *a: calls.append("bad"); t2._shed_if_lagging("standard", c2)
check(calls == [(100000, 100000, 2)] and t2.stats["shed"] == 0, "no shed under limit")
# -- a crashing hook must not break the lane
c3 = FakeC(0, 50000); t3 = topic_source.TopicSource([("standard", c3)], max_lag=1000, lag_check_s=0)
def boom(*a): raise RuntimeError("x")
t3.on_shed = boom; t3._shed_if_lagging("standard", c3)
check(t3.stats["shed"] == 50000 and c3.seeks == [50000], "hook crash contained")
# -- no hook set: unchanged
c4 = FakeC(0, 50000); t4 = topic_source.TopicSource([("standard", c4)], max_lag=1000, lag_check_s=0)
t4._shed_if_lagging("standard", c4); check(t4.stats["shed"] == 50000, "works without hook")
# -- critical lane never shed
c5 = FakeC(0, 50000); t5 = topic_source.TopicSource([("critical", c5)], max_lag=1000, lag_check_s=0)
t5.on_shed = lambda *a: calls.append("bad"); t5._shed_if_lagging("critical", c5)
check(t5.stats["shed"] == 0 and c5.seeks == [], "critical lane untouched")

# -- shed_alert: shape, accumulation, rate limit
S = alert_publisher._SHED_STATE; S["last"], S["pending"] = 0.0, 0
a = alert_publisher.shed_alert(20000, 20000, 2, now=1000.0, tenant="cust-1")
check(a and a["comm"] == "detection:TELEMETRY_SHED" and a["type"] == "detection" and a["alert"] is True, "alert shape")
check(a["customer_id"] == "cust-1" and "20000" in a["file"] and "remain in storage" in a["file"], "alert content")
check(alert_publisher.shed_alert(5000, 25000, 2, now=1010.0) is None, "rate limited inside 60 s")
check(alert_publisher.shed_alert(7000, 32000, 2, now=1030.0) is None, "still limited")
b = alert_publisher.shed_alert(3000, 35000, 2, now=1061.0)
check(b and "15000" in b["file"], "accumulated lag reported after the window: %r" % (b and b["file"]))
check(alert_publisher.shed_alert(1, 35001, 2, now=1062.0) is None, "window restarts")
print("ALL %d CHECKS OK" % ok)
