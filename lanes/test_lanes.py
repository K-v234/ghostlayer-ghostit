import json, os, socket, tempfile, threading, unittest
import ingest_pb2 as pb
import ghost_events as ev_mod
from ghost_events import Deduper, decode, event_to_legacy, to_pipeline_event
from topic_source import TopicSource
import storage_lane


def make_event(seq=1, tenant="t1", comm="mshta.exe", critical=False, eid=None):
    e = pb.Event(schema_version=1, tenant_id=tenant, endpoint_id="laptop-1", event_id=eid or "evt-%d" % seq,
                 boot_id="b", monotonic_sequence=seq, event_time_ns=1_700_000_000_000_000_000,
                 ingest_time_ns=1_700_000_005_000_000_000, source_platform="linux", event_type="process_exec",
                 priority=pb.PRIORITY_CRITICAL if critical else pb.PRIORITY_STANDARD)
    e.process.pid, e.process.ppid, e.process.comm = 77001, 4, comm
    e.process.cmdline, e.process.exe_path = comm + " http://203.0.113.9/p.hta", "/usr/bin/" + comm
    e.user.uid = 1000
    e.attributes["dport"], e.attributes["daddr"], e.attributes["score"], e.attributes["file"] = "443", "1.2.3.4", "7.5", "/tmp/x"
    return e


class Msg:
    def __init__(self, value=None, code=None):
        self._v, self._c = value, code
    def value(self): return self._v
    def error(self):
        if self._c is None: return None
        c = self._c
        class E:
            def code(self_): return c
            def __str__(self_): return "err %s" % c
        return E()


class FakeConsumer:
    def __init__(self, batches):
        self.batches, self.commits, self.closed = list(batches), 0, False
    def consume(self, num_messages, timeout):
        return self.batches.pop(0) if self.batches else []
    def commit(self, asynchronous=False): self.commits += 1
    def close(self): self.closed = True


class MappingTests(unittest.TestCase):
    def test_legacy_shape_has_everything_the_detectors_read(self):
        d = event_to_legacy(make_event(), 42)
        self.assertEqual((d["id"], d["type"], d["event_type"], d["comm"], d["pid"], d["ppid"]), (42, "process_exec", "process_exec", "mshta.exe", 77001, 4))
        self.assertEqual((d["args"], d["path"], d["uid"], d["host"]), ("mshta.exe http://203.0.113.9/p.hta", "/usr/bin/mshta.exe", 1000, "laptop-1"))
        self.assertEqual((d["dport"], d["daddr"], d["score"], d["file"]), (443, "1.2.3.4", 7.5, "/tmp/x"))
        self.assertEqual((d["ts"], d["received_at"], d["customer_id"]), (1_700_000_000_000_000_000, 1_700_000_005, "t1"))

    def test_pipeline_shape_drops_gateway_only_fields(self):
        p = to_pipeline_event(make_event())
        self.assertNotIn("id", p); self.assertNotIn("customer_id", p); self.assertNotIn("event_uuid", p)
        self.assertEqual((p["comm"], p["type"], p["pid"]), ("mshta.exe", "process_exec", 77001))

    def test_bad_attribute_numbers_are_ignored_not_fatal(self):
        e = make_event(); e.attributes["dport"] = "abc"
        self.assertNotIn("dport", event_to_legacy(e, 1))

    def test_decode_rejects_garbage_and_incomplete(self):
        self.assertIsNone(decode(b"\xff\xff\xff"))
        self.assertIsNone(decode(pb.Event(event_id="x").SerializeToString()))   # no tenant
        self.assertIsNotNone(decode(make_event().SerializeToString()))

    def test_deduper_is_bounded(self):
        d = Deduper(size=2)
        self.assertFalse(d.seen_before("a")); self.assertTrue(d.seen_before("a"))
        d.seen_before("b"); d.seen_before("c")           # evicts "a"
        self.assertFalse(d.seen_before("a"))


class TopicSourceTests(unittest.TestCase):
    def test_critical_first_dedup_malformed_and_commit_on_next_fetch(self):
        crit = FakeConsumer([[Msg(make_event(1, critical=True).SerializeToString())]])
        std = FakeConsumer([[Msg(make_event(2).SerializeToString()), Msg(make_event(2).SerializeToString()),
                             Msg(b"garbage-bytes\xff"), Msg(code=-191), Msg(code=-195)]])
        src = TopicSource([("critical", crit), ("standard", std)])
        out = src.fetch_events()
        self.assertEqual([e.event_id for e in out], ["evt-1", "evt-2"])         # critical first, duplicate dropped
        self.assertEqual((src.stats["duplicates"], src.stats["malformed"]), (1, 1))
        self.assertEqual((crit.commits, std.commits), (0, 0))                   # not committed while processing
        src.fetch_events()
        self.assertEqual((crit.commits, std.commits), (1, 1))                   # committed when the next fetch starts
        src.fetch_events()
        self.assertEqual((crit.commits, std.commits), (1, 1))                   # nothing consumed -> nothing to commit

    def test_fetch_returns_detector_shaped_events_with_increasing_ids(self):
        std = FakeConsumer([[Msg(make_event(1).SerializeToString()), Msg(make_event(2).SerializeToString())]])
        src = TopicSource([("standard", std)])
        out = src.fetch()
        self.assertEqual([e["comm"] for e in out], ["mshta.exe", "mshta.exe"])
        self.assertLess(out[0]["id"], out[1]["id"])

    def test_batch_limit_is_respected(self):
        crit = FakeConsumer([[Msg(make_event(i, critical=True).SerializeToString()) for i in range(1, 4)]])
        std = FakeConsumer([[Msg(make_event(9).SerializeToString())]])
        src = TopicSource([("critical", crit), ("standard", std)], max_batch=3)
        self.assertEqual(len(src.fetch_events()), 3)
        self.assertEqual(std.batches, [[std.batches[0][0]]])                     # standard untouched this round


def collecting_server(received):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8); srv.settimeout(5)
    def run():
        try:
            while True:
                conn, _ = srv.accept(); data = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk: break
                    data += chunk
                received.append(data); conn.close()
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


def keys_file(mapping):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); json.dump(mapping, f); f.close(); return f.name


class StorageLaneTests(unittest.TestCase):
    def setUp(self):
        import os as _os
        self._old_fwd = _os.environ.get("GHOST_STORE_FORWARD"); _os.environ["GHOST_STORE_FORWARD"] = "all"   # the lane filters by default (see test_storage_filter)

    def tearDown(self):
        import os as _os
        if self._old_fwd is None: _os.environ.pop("GHOST_STORE_FORWARD", None)
        else: _os.environ["GHOST_STORE_FORWARD"] = self._old_fwd

    def test_forwards_pipeline_shaped_events_with_tenant_key(self):
        received = []; srv, port = collecting_server(received)
        std = FakeConsumer([[Msg(make_event(1, tenant="t1").SerializeToString()), Msg(make_event(2, tenant="t2").SerializeToString())]])
        src = TopicSource([("standard", std)])
        fwd = storage_lane.Forwarder("127.0.0.1", port, keys_file({"k1": "t1", "k2": "t2"}))
        stats = {"forwarded": 0, "no_key": 0}
        storage_lane.process_once(src, fwd, stats)
        for _ in range(60):
            if len(received) == 2: break
            threading.Event().wait(0.05)
        srv.close()
        self.assertEqual(stats["forwarded"], 2)
        bodies = {r.split(b"\n")[0]: json.loads(r.split(b"\n")[1]) for r in received}
        self.assertEqual(set(bodies), {b"k1", b"k2"})
        self.assertEqual(bodies[b"k1"][0]["comm"], "mshta.exe")
        self.assertNotIn("customer_id", bodies[b"k1"][0])
        self.assertEqual(std.commits, 0)                                         # committed only on the next fetch

    def test_unknown_tenant_is_counted_not_crashed(self):
        std = FakeConsumer([[Msg(make_event(1, tenant="ghost").SerializeToString())]])
        src = TopicSource([("standard", std)])
        fwd = storage_lane.Forwarder("127.0.0.1", 1, keys_file({"k": "t1"}))
        stats = {"forwarded": 0, "no_key": 0}
        storage_lane.process_once(src, fwd, stats)
        self.assertEqual(stats["no_key"], 1)

    def test_pipeline_down_raises_and_nothing_is_committed(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        std = FakeConsumer([[Msg(make_event(1, tenant="t1").SerializeToString())]])
        src = TopicSource([("standard", std)])
        fwd = storage_lane.Forwarder("127.0.0.1", port, keys_file({"k": "t1"}))
        with self.assertRaises(OSError):
            storage_lane.process_once(src, fwd, {"forwarded": 0, "no_key": 0})
        self.assertEqual(std.commits, 0)


if __name__ == "__main__":
    unittest.main()
