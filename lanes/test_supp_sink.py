import os, sys, json, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from supplemental_sink import supplemental_needs, TopicSink


class FakeProducer:
    def __init__(self, fail=None, left=0):
        self.sent, self.cbs, self.fail, self.left = [], [], fail, left
    def produce(self, topic, key=None, value=None, on_delivery=None):
        self.sent.append((topic, key, value)); self.cbs.append(on_delivery)
    def poll(self, t): pass
    def flush(self, t):
        for cb in self.cbs:
            cb(self.fail, None)
        return self.left


class T(unittest.TestCase):
    def test_filter_matches_the_old_file_open_rule(self):
        self.assertTrue(supplemental_needs({"type": "open", "file": "/tmp/a.sh"}))
        self.assertTrue(supplemental_needs({"event_type": "open", "path": "/dev/shm/x"}))
        self.assertFalse(supplemental_needs({"type": "open", "file": "/etc/passwd"}))
        self.assertFalse(supplemental_needs({"type": "write", "file": "/tmp/a"}))
        self.assertFalse(supplemental_needs({"type": "open"}))
        self.assertFalse(supplemental_needs({"alert": True, "score": 90, "type": "exec", "file": "/tmp/x"}))

    def test_sink_publishes_json_with_a_key(self):
        p = FakeProducer()
        s = TopicSink(p, "ghost.events.supplemental.v1")
        self.assertTrue(s.send("tenant-a", [{"machine_id": "m1", "type": "open", "file": "/tmp/a"}]))
        topic, key, value = p.sent[0]
        self.assertEqual((topic, key), ("ghost.events.supplemental.v1", b"m1"))
        self.assertEqual(json.loads(value)["file"], "/tmp/a")
        self.assertEqual(s.stats["sent"], 1)

    def test_a_delivery_error_raises_so_the_batch_is_read_again(self):
        s = TopicSink(FakeProducer(fail="broker down"), "t")
        with self.assertRaises(OSError):
            s.send("t", [{"type": "open", "file": "/tmp/a"}])
        self.assertEqual(s.stats["sent"], 0)

    def test_unflushed_records_raise(self):
        s = TopicSink(FakeProducer(left=2), "t")
        with self.assertRaises(OSError):
            s.send("t", [{"type": "open", "file": "/tmp/a"}])


if __name__ == "__main__":
    unittest.main()
