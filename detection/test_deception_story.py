import unittest

import finding as F
from deception_story import coverage, false_triggers, hit_to_finding, is_hit, related_events

T0 = 1_800_000_000_000_000_000


def hit(actor="10.0.0.9", cid="decoy-smb", **kw):
    e = {"ts": T0, "pid": 0, "comm": "canary", "type": "canary_hit", "score": 100, "alert": True, "machine_id": "vm-test", "daddr": actor,
         "canary_id": cid, "file": "Decoy SMB probe (smb2)", "reasons": ["canary_hit:honeypot_smb", "method:decoy_probe", "x"],
         "canary_extra": {"proto": "smb", "probe": "smb2", "bytes": 40}}
    e.update(kw)
    return e


def ev(dt, **kw):
    e = {"ts": T0 + int(dt * 1e9), "machine_id": "vm-test", "type": "connect", "comm": "nmap", "daddr": "10.0.0.9", "dport": 445, "pid": 77}
    e.update(kw)
    return e


class HitToFinding(unittest.TestCase):
    def test_hit_names_decoy_method_actor_and_related_events(self):
        f = hit_to_finding(hit(), [ev(-5, daddr="10.0.0.9"), ev(3, daddr="10.0.0.9", dport=139), ev(10, daddr="8.8.8.8", comm="curl")])
        self.assertEqual((f.detector, f.unit, f.score, f.flag), ("deception_hit", "rule_confidence_pct", 100.0, True))
        self.assertEqual(f.entity_key, "10.0.0.9 -> decoy-smb")
        d = f.evidence[0]
        self.assertEqual((d.kind, d.name, d.detail["method"], d.detail["token_type"], d.detail["probe"]), ("deception", "decoy-smb", "decoy_probe", "honeypot_smb", "smb2"))
        self.assertEqual(len(f.evidence), 3)                       # decoy + 2 related; the 8.8.8.8 event is someone else
        self.assertEqual([e.detail["seconds_from_hit"] for e in f.evidence[1:]], [3.0, -5.0])       # nearest first
        F.Finding.from_dict(f.to_dict())

    def test_related_events_are_nearest_first_and_bounded_by_window_and_machine(self):
        h = hit()
        evs = [ev(-100), ev(2), ev(400), ev(1, machine_id="other-host"), ev(5, type="canary_hit")]
        got = related_events(h, evs, window_s=300)
        self.assertEqual([round((e["ts"] - T0) / 1e9) for e in got], [2, -100])

    def test_a_hit_with_nothing_around_says_so(self):
        f = hit_to_finding(hit(), [])
        self.assertEqual(len(f.evidence), 1)
        self.assertEqual(f.context["related"], 0)
        self.assertIn("0 related", f.reason)

    def test_program_actor_matches_by_comm(self):
        f = hit_to_finding(hit(actor="python3", cid="canary-token-1", reasons=["canary_hit:aws_key", "method:file_open"]), [ev(1, comm="python3", daddr="1.2.3.4")])
        self.assertEqual(f.evidence[0].detail["method"], "file_open")
        self.assertEqual(len(f.evidence), 2)

    def test_not_a_hit_gives_none(self):
        self.assertIsNone(hit_to_finding({"type": "connect", "ts": 1}))
        self.assertIsNone(hit_to_finding(hit(canary_id="")))
        self.assertIsNone(hit_to_finding(hit(ts=None)))
        self.assertFalse(is_hit("x"))

    def test_known_benign_actor_is_still_reported_but_marked(self):
        f = hit_to_finding(hit(actor="10.0.0.50"), [], benign_actors=["10.0.0.50"])
        self.assertTrue(f.flag)
        self.assertTrue(f.context["known_benign_actor"])
        self.assertFalse(hit_to_finding(hit(), []).context["known_benign_actor"])


class Measurements(unittest.TestCase):
    def test_coverage_lists_what_was_never_exercised(self):
        inv = ["decoy-smb", "decoy-rdp", "decoy-mysql", "canary-aws"]
        c = coverage(inv, [hit(cid="decoy-smb"), hit(cid="mystery")], exercised=["decoy-rdp"])
        self.assertEqual(c["touched"], ["decoy-smb"])
        self.assertEqual(c["tested_by_drill"], ["decoy-rdp"])
        self.assertEqual(c["never_exercised"], ["canary-aws", "decoy-mysql"])
        self.assertEqual(c["unknown_ids_seen"], ["mystery"])
        self.assertEqual(c["coverage_fraction"], 0.5)
        self.assertIsNone(coverage([], [])["coverage_fraction"])

    def test_false_trigger_rate_is_none_without_hits(self):
        self.assertIsNone(false_triggers([], ["x"])["false_trigger_rate"])
        r = false_triggers([hit(actor="10.0.0.50"), hit(actor="10.0.0.50"), hit(actor="6.6.6.6"), {"type": "other"}], ["10.0.0.50"])
        self.assertEqual((r["hits"], r["from_known_benign"], r["by_actor"]), (3, 2, {"10.0.0.50": 2}))
        self.assertAlmostEqual(r["false_trigger_rate"], 2 / 3)


if __name__ == "__main__":
    unittest.main()
