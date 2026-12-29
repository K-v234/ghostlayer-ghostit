import unittest

import finding as F
from story import build, to_text

E = F.Evidence


def fnd(det, start, end, key, ev, etype="flow", **kw):
    d = dict(detector=det, version="v1", entity_type=etype, entity_key=key, window_start=start, window_end=end, score=1.0, unit="benign_rarity_log10",
             evidence=tuple(ev), reason=det + " reason", flag=True)
    d.update(kw)
    return F.Finding(**d)


class Story(unittest.TestCase):
    def test_observed_link_comes_from_pid_fields_only(self):
        a = fnd("rule:R1", 100, 100, "m", [E("rule", "R1"), E("event", "bash", {"pid": 500})], etype="machine")
        b = fnd("flow", 400, 415, "curl -> 10.0.0.0/24", [E("flow", "curl -> 10.0.0.0/24"), E("event", "curl", {"pid": 600, "ppid": 500})])
        s = build([b, a], max_gap_s=60)
        self.assertEqual([x["detector"] for x in s["machine_steps"]], ["rule:R1", "flow"])      # ordered by time
        obs = [l for l in s["links"] if l["kind"] == "observed"]
        self.assertEqual(len(obs), 1)
        self.assertEqual((obs[0]["how"], obs[0]["from"], obs[0]["to"]), ("spawned", 0, 1))
        self.assertEqual([l for l in s["links"] if l["how"] == "followed_within"], [])         # 300 s gap > 60
        self.assertEqual((s["observed_links"], s["inferred_links"]), (1, 0))

    def test_timing_and_names_are_inferred_never_observed(self):
        a = fnd("flow", 100, 115, "curl -> 10.0.0.0/24", [E("flow", "curl -> 10.0.0.0/24")])
        b = fnd("deception_hit", 150, 150, "10.0.0.9 -> decoy-smb", [E("deception", "decoy-smb"), E("flow", "curl -> 10.0.0.0/24")])
        s = build([a, b])
        kinds = {(l["how"], l["kind"]) for l in s["links"]}
        self.assertEqual(kinds, {("same_name", "inferred"), ("followed_within", "inferred")})
        self.assertEqual(s["observed_links"], 0)
        t = to_text(s)
        self.assertIn("INFERRED (may be related)", t)
        self.assertNotIn("OBSERVED", t)

    def test_unrelated_far_apart_steps_have_no_links(self):
        a = fnd("flow", 100, 115, "a -> x", [E("flow", "a -> x")])
        b = fnd("rule:R2", 9000, 9000, "m", [E("rule", "R2")], etype="machine")
        self.assertEqual(build([a, b])["links"], [])

    def test_sensor_findings_become_blind_spots_not_steps(self):
        a = fnd("flow", 100, 115, "a -> x", [E("flow", "a -> x")])
        sil = F.Finding("sensor_silence", "v1", "machine", "vm-test", 130.0, 300.0, 170.0, "silence_seconds", (E("sensor", "telemetry stopped"),), "no telemetry for 170 s", flag=True)
        far = F.Finding("sensor_loss", "v1", "machine", "vm-test", 90000.0, 90300.0, 0.05, "loss_fraction", (E("sensor", "agent reports dropped events"),), "far away", flag=True)
        s = build([a, sil, far])
        self.assertEqual(len(s["machine_steps"]), 1)
        self.assertEqual([b["kind"] for b in s["blind_spots"]], ["sensor_silence"])
        self.assertIn("BLIND SPOT", to_text(s))
        self.assertIn("cannot appear", to_text(s))

    def test_empty_and_invalid_inputs(self):
        s = build([])
        self.assertEqual((s["machine_steps"], s["links"], s["blind_spots"]), ([], [], []))
        with self.assertRaises(F.FindingError):
            build([fnd("flow", 1, 2, "k", [])])           # a finding without evidence cannot be part of a story

    def test_pid_zero_never_links(self):
        a = fnd("rule:R1", 100, 100, "m", [E("rule", "R1"), E("event", "x", {"pid": 0})], etype="machine")
        b = fnd("flow", 100000, 100015, "k -> y", [E("flow", "k -> y"), E("event", "y", {"pid": 7, "ppid": 0})])
        self.assertEqual([l for l in build([a, b])["links"] if l["kind"] == "observed"], [])


if __name__ == "__main__":
    unittest.main()
