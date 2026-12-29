import json
import math
import unittest

import finding as F
import finding_adapters as A
from rules import Detection


def ev(name="curl -> 10.0.0.0/24", kind="flow"):
    return F.Evidence(kind, name)


def mk(**kw):
    d = dict(detector="flow", version="v1", entity_type="flow", entity_key="curl -> 10.0.0.0/24", window_start=0.0, window_end=15.0, score=2.0,
             unit="benign_rarity_log10", evidence=(ev(),), reason="r")
    d.update(kw)
    return F.Finding(**d)


class Validation(unittest.TestCase):
    def test_valid_finding_round_trips(self):
        f = mk(confidence=0.7, flag=True, context={"platform": "windows"}, limits=("x",))
        self.assertEqual(F.Finding.from_dict(json.loads(json.dumps(f.to_dict()))), f)

    def test_a_finding_without_named_evidence_is_refused(self):
        for bad in ((), (F.Evidence("flow", ""),), (F.Evidence("nonsense", "x"),), ("text",)):
            with self.assertRaises(F.FindingError):
                mk(evidence=bad).validate()

    def test_missing_is_not_zero(self):
        for bad in (None, float("nan"), float("inf"), True, "3"):
            with self.assertRaises(F.FindingError):
                mk(score=bad).validate()
        self.assertIsNone(mk().confidence)              # not calibrated stays None
        with self.assertRaises(F.FindingError):
            mk(confidence=1.5).validate()
        with self.assertRaises(F.FindingError):
            mk(confidence=True).validate()

    def test_unit_entity_window_and_strings_are_checked(self):
        for kw in ({"unit": "points"}, {"entity_type": "galaxy"}, {"window_start": 20.0}, {"detector": " "}, {"reason": ""}, {"flag": "yes"}):
            with self.assertRaises(F.FindingError):
                mk(**kw).validate()

    def test_from_dict_refuses_other_schemas(self):
        with self.assertRaises(F.FindingError):
            F.Finding.from_dict({"schema": "other"})


class Combining(unittest.TestCase):
    def test_corroboration_never_adds_scores_or_mixes_units(self):
        a = mk(score=2.0, flag=True)
        b = mk(detector="rule:R1", unit="rule_confidence_pct", score=90.0, flag=True, evidence=(F.Evidence("rule", "R1"),))
        c = mk(detector="snn_shadow", unit="raw_model_score", score=0.4, flag=False, evidence=(F.Evidence("model_window", "snn:m"),))
        r = F.corroboration([a, b, c])
        self.assertEqual(r["max_by_unit"], {"benign_rarity_log10": 2.0, "rule_confidence_pct": 90.0, "raw_model_score": 0.4})
        self.assertEqual(r["flagged_by"], ["flow", "rule:R1"])
        self.assertEqual(r["detectors"], ["flow", "rule:R1", "snn_shadow"])
        self.assertNotIn(92.4, r["max_by_unit"].values())

    def test_a_weak_detector_cannot_raise_a_strong_one(self):
        strong = mk(score=3.0)
        weak = mk(detector="x", score=0.1)
        self.assertEqual(F.corroboration([strong, weak])["max_by_unit"]["benign_rarity_log10"], 3.0)

    def test_incidents_merge_close_windows_per_entity_and_detector(self):
        fs = [mk(window_start=s, window_end=s + 15, flag=True) for s in (0, 15, 30, 200, 215)]
        self.assertEqual(F.count_incidents(fs), 2)
        self.assertEqual(F.count_incidents(fs, gap=500), 1)
        other = mk(entity_key="ssh -> 10.1.0.0/24", window_start=0, window_end=15, flag=True)
        self.assertEqual(F.count_incidents(fs + [other]), 3)
        self.assertEqual(F.count_incidents([mk(flag=False), mk(flag=None)]), 0)


class Adapters(unittest.TestCase):
    def test_rule_detection_object_and_dict(self):
        d = Detection(rule_id="R017", severity="high", title="persistence file write", description="d", confidence=85,
                      evidence=[{"type": "write", "comm": "bash", "file": "/etc/cron.d/x", "extra": 1}], detection_method="deterministic_rule")
        f = A.from_rule_detection(d, "vm-test", 1000.0, "linux")
        self.assertEqual((f.detector, f.unit, f.score, f.confidence, f.flag), ("rule:R017", "rule_confidence_pct", 85.0, 0.85, True))
        self.assertEqual([e.kind for e in f.evidence], ["rule", "event"])
        self.assertNotIn("extra", f.evidence[1].detail)
        g = A.from_rule_detection({"rule_id": "R1", "confidence": 50, "title": "t", "evidence": []}, "m", 1.0)
        self.assertEqual(g.evidence[0].name, "R1")
        self.assertIsNone(A.from_rule_detection({"rule_id": "", "confidence": 5}, "m", 1))
        self.assertIsNone(A.from_rule_detection({"rule_id": "R", "confidence": None}, "m", 1))

    def test_snn_record_ok_and_unavailable(self):
        rec = {"t": 1000, "machine": "vm-test", "model": "snn-1", "sha": "ab", "events": 50, "live_max": 3.0, "live_alerts": 0, "cost_ms": 0.1,
               "score": 0.31, "threshold": 0.5, "flag": False, "status": "ok"}
        f = A.from_snn_record(rec)
        self.assertEqual((f.detector, f.unit, f.score, f.flag, f.confidence), ("snn_shadow", "raw_model_score", 0.31, False, None))
        self.assertEqual(f.window_end - f.window_start, 10.0)
        self.assertIsNone(A.from_snn_record({"t": 1, "machine": "m", "score": None, "status": "unavailable"}))
        self.assertIsNone(A.from_snn_record({"t": 1, "machine": "m", "score": 0.1, "status": "unavailable"}))
        self.assertIsNone(A.from_snn_record("x"))

    def test_flow_part_names_its_flow_or_tool_or_is_not_a_finding(self):
        f = A.from_flow_part("vm-test", 0, 15, "beacon", 1.2, flow=("curl", "10.0.0.0/24"), flag=True)
        self.assertEqual((f.entity_type, f.entity_key, f.evidence[0].kind), ("flow", "curl -> 10.0.0.0/24", "flow"))
        t = A.from_flow_part("vm-test", 0, 15, "priv", 2.0, tool="sudo")
        self.assertEqual((t.entity_type, t.evidence[0].kind, t.evidence[0].name), ("process", "tool", "sudo"))
        self.assertIsNone(A.from_flow_part("vm-test", 0, 15, "fanin", 1.0))
        self.assertIsNone(A.from_flow_part("vm-test", 0, 15, "priv", 1.0))

    def test_adapters_do_not_modify_their_input(self):
        rec = {"t": 1000, "machine": "m", "model": "v", "events": 1, "score": 0.2, "threshold": 0.5, "flag": False, "status": "ok"}
        before = json.dumps(rec, sort_keys=True)
        A.from_snn_record(rec)
        self.assertEqual(before, json.dumps(rec, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
