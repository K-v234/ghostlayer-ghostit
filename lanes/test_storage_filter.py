"""Run in the storage-lane image: PYTHONPATH=lanes python -m unittest lanes.test_storage_filter  (or python lanes/test_storage_filter.py)"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import storage_lane as sl


class Needs(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("GHOST_STORE_FORWARD", None); os.environ.pop("GHOST_STORE_FORWARD_MIN_SCORE", None)

    def setUp(self):
        os.environ.pop("GHOST_STORE_FORWARD", None); os.environ.pop("GHOST_STORE_FORWARD_MIN_SCORE", None)

    def test_alerts_and_scored_events_are_forwarded(self):
        self.assertTrue(sl.pipeline_needs({"alert": True, "score": 1}))
        self.assertTrue(sl.pipeline_needs({"score": 40}))
        self.assertTrue(sl.pipeline_needs({"score": 95}))
        self.assertFalse(sl.pipeline_needs({"score": 39}))
        self.assertFalse(sl.pipeline_needs({"type": "read", "score": 10}))
        self.assertFalse(sl.pipeline_needs({}))

    def test_supplemental_file_opens_match_the_pipeline_endpoint_rule(self):
        self.assertTrue(sl.pipeline_needs({"type": "open", "file": "/tmp/x", "score": 0}))
        self.assertTrue(sl.pipeline_needs({"event_type": "open", "path": "/dev/shm/y", "score": 0}))
        self.assertFalse(sl.pipeline_needs({"type": "open", "file": "/etc/passwd", "score": 0}))
        self.assertFalse(sl.pipeline_needs({"type": "read", "file": "/tmp/x", "score": 0}))

    def test_non_numeric_score_is_not_silently_dropped(self):
        self.assertTrue(sl.pipeline_needs({"score": "high"}))

    def test_rollback_switch_forwards_everything(self):
        os.environ["GHOST_STORE_FORWARD"] = "all"
        self.assertTrue(sl.pipeline_needs({"score": 0}))

    def test_threshold_is_configurable(self):
        os.environ["GHOST_STORE_FORWARD_MIN_SCORE"] = "60"
        self.assertFalse(sl.pipeline_needs({"score": 50})); self.assertTrue(sl.pipeline_needs({"score": 60}))


class Process(unittest.TestCase):
    def setUp(self):
        os.environ.pop("GHOST_STORE_FORWARD", None); os.environ.pop("GHOST_STORE_FORWARD_MIN_SCORE", None)

    def test_only_needed_events_reach_the_forwarder_and_the_rest_are_counted(self):
        class Ev:
            def __init__(self, d): self.d, self.tenant_id = d, "t1"
        evs = [Ev({"score": 5}), Ev({"score": 50}), Ev({"alert": True}), Ev({"score": 0, "type": "open", "file": "/tmp/a"}), Ev({"score": 9})]
        class Src:
            def fetch_events(self): return evs
        sent = []
        class Fwd:
            def send(self, tenant, events): sent.extend(events); return True
        sl.to_pipeline_event = lambda ev: dict(ev.d)
        stats = {"forwarded": 0, "no_key": 0, "filtered": 0}
        sl.process_once(Src(), Fwd(), stats)
        self.assertEqual(len(sent), 3); self.assertEqual(stats["forwarded"], 3); self.assertEqual(stats["filtered"], 2)
        self.assertTrue(all(e["_archived"] for e in sent))

    def test_an_event_that_cannot_be_converted_is_counted_and_skipped_not_fatal(self):
        """WI-PL-02: before, one such event raised out of process_once, the lane exited, and the same batch came back forever."""
        class Ev:
            def __init__(self, d): self.d, self.tenant_id, self.event_id = d, "t1", "e"
        evs = [Ev({"score": 50}), Ev(None), Ev({"score": 60})]
        class Src:
            def fetch_events(self): return evs
        sent = []
        class Fwd:
            def send(self, tenant, events): sent.extend(events); return True
        sl.to_pipeline_event = lambda ev: dict(ev.d)   # dict(None) raises TypeError for the middle event
        stats = {"forwarded": 0, "no_key": 0, "filtered": 0}
        sl.process_once(Src(), Fwd(), stats)
        self.assertEqual(stats["poison"], 1)
        self.assertEqual(len(sent), 2)


if __name__ == "__main__":
    unittest.main()
