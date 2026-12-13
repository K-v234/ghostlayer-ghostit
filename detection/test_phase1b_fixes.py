"""Phase 1.1/1.2 regression tests: scoring never trains the baseline; alert spool is durable (default on the data volume, fsync on write).
  python -m unittest detection.test_phase1b_fixes -v        (from the repo root)"""
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detection.behavioral.baseline import BEHAVIORAL_FEATURES, EWMAFeatureTracker, EntityBaseline   # noqa: E402
from detection import alert_publisher                                                              # noqa: E402


class BaselineScoring(unittest.TestCase):
    def test_peek_does_not_change_tracker(self):
        t = EWMAFeatureTracker()
        for i in range(30):
            t.update(10.0 + (i % 3))
        before = (t.ema, t.var, t.n)
        z = t.peek(500.0)
        self.assertGreater(z, 3.0)
        self.assertEqual((t.ema, t.var, t.n), before)

    def test_anomaly_score_does_not_update_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            b = EntityBaseline("test-entity", state_dir=d)
            f = BEHAVIORAL_FEATURES[0]
            for i in range(30):
                b.update({f: 10.0 + (i % 3)})
            before = {k: (v.ema, v.var, v.n) for k, v in b.trackers.items()}
            b.anomaly_score({f: 400.0})
            after = {k: (v.ema, v.var, v.n) for k, v in b.trackers.items()}
            self.assertEqual(before, after)


class AlertSpool(unittest.TestCase):
    def test_default_spool_is_on_data_volume(self):
        env = dict(os.environ)
        env.pop("GHOST_ALERT_SPOOL", None)
        with mock.patch.dict(os.environ, env, clear=True):
            pub = alert_publisher.AlertPublisher.from_env()
        self.assertEqual(pub._spool, "/data/ghost_alert_spool.jsonl")

    def test_spool_write_is_fsynced(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "spool.jsonl")
            pub = alert_publisher.AlertPublisher(lambda: None, "t", path)
            with mock.patch.object(alert_publisher.os, "fsync") as fs:
                pub._to_spool("k", "v")
            self.assertTrue(fs.called)
            self.assertEqual(pub.stats["spooled"], 1)
            self.assertTrue(os.path.getsize(path) > 0)


if __name__ == "__main__":
    unittest.main()
