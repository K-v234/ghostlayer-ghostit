import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from detection.ransomware import file_entropy_monitor as M


def mon(publish):
    m = object.__new__(M.FileEntropyMonitor)
    m.pipeline_host, m.pipeline_port, m._publish = "127.0.0.1", 9, publish      # port 9: nothing listens, the TCP send fails quietly
    return m


class T(unittest.TestCase):
    def test_alert_takes_the_durable_path(self):
        got = []
        mon(got.append)._emit([{"alert": True, "file": "/a"}])
        self.assertEqual(got, [{"alert": True, "file": "/a"}])

    def test_telemetry_is_not_published_as_an_alert(self):
        got = []
        mon(got.append)._emit([{"alert": False, "file": "/b"}])
        self.assertEqual(got, [])

    def test_mixed_batch_publishes_only_alerts(self):
        got = []
        mon(got.append)._emit([{"alert": True, "file": "/a"}, {"alert": False, "file": "/b"}])
        self.assertEqual([g["file"] for g in got], ["/a"])

    def test_publish_failure_does_not_raise(self):
        def boom(_):
            raise RuntimeError("broker down")
        mon(boom)._emit([{"alert": True, "file": "/a"}])

    def test_without_publisher_old_behaviour(self):
        mon(None)._emit([{"alert": True, "file": "/a"}])


if __name__ == "__main__":
    unittest.main()
