"""Shadow tap: scores a window a second way, logs it, never changes anything, off unless <dir>/ENABLED exists.
Run: cd detection/behavioral && GHOST_INTERNAL_SECRET=x python3 -m unittest test_shadow_tap"""
import json, os, sys, tempfile, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shadow_tap as T
import features_v2 as F

NAMES = list(F.NAMES_V4)


def model(platform="linux", thr=2.0):
    n = len(NAMES)
    return {"kind": "ghost.shadow_candidate.v1", "platform": platform, "schema": "ghost.behaviour.v4", "med": [0.0] * n, "scale": [1.0] * n,
            "usable": [True] * n, "ref": [1.0] * n, "threshold": thr, "model_id": "fcz-test"}


def tap_in(d, enable=True, platforms="vm=linux", m=None):
    if m is not False:
        json.dump(m or model(), open(os.path.join(d, "m.json"), "w"))
    open(os.path.join(d, "platforms"), "w").write(platforms)
    if enable:
        open(os.path.join(d, "ENABLED"), "w").write("")
    t = T.ShadowTap(directory=d)
    t._checked = 0.0
    return t


def log(d):
    p = os.path.join(d, "shadow_log.jsonl")
    return [json.loads(x) for x in open(p)] if os.path.exists(p) else []


class Tap(unittest.TestCase):
    def test_agent_time_is_kept_so_connection_timing_can_be_observed(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d)
            for i in range(8):
                t.add("e", {"type": "connect", "comm": "x", "machine_id": "vm", "pid": 1, "ppid": 0, "daddr": "10.0.0.9", "ts": 5_000_000_000 + i * 2_000_000_000})
            w = t._w["vm"]
            self.assertEqual(len(w.connects), 8)
            v, o, q = w.compute()
            self.assertTrue(o["net_gap_cv"])                       # was always False live before the fix
            self.assertAlmostEqual(v["net_gap_cv"], 0.0, places=6)  # a perfectly regular beacon
            self.assertNotEqual(w.connects[0]["ts"], 5_000_000_000)  # ts itself is still the platform receive time

    def test_off_without_enabled_file(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d, enable=False)
            t.add("e", {"type": "exec", "comm": "ls", "machine_id": "vm", "pid": 1, "ppid": 0})
            t.note("e", 0.1, False); t._close("vm", time.time() + 20)
            self.assertEqual(log(d), [])

    def test_logs_a_score_and_active_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d)
            for i in range(30):
                t.add("e", {"type": "exec", "comm": "x%d" % i, "machine_id": "vm", "pid": 100 + i, "ppid": 1, "ts": time.time()})
            t.note("e", 0.42, False); t._close("vm", time.time() + 20)
            r = log(d)
            self.assertEqual(len(r), 1)
            self.assertEqual(r[0]["active_max"], 0.42)
            self.assertEqual(r[0]["status"], "ok")
            self.assertGreater(r[0]["candidate"], 0)
            self.assertIn("flag", r[0])
            self.assertEqual(len(r[0]["top"]), 3)
            self.assertEqual(len(r[0]["top"][0]), 4)

    def test_unknown_platform_is_unavailable_not_zero(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d, platforms="other=windows")
            t.add("e", {"type": "exec", "comm": "ls", "machine_id": "vm", "pid": 1, "ppid": 0})
            t.note("e", 0.1, False); t._close("vm", time.time() + 20)
            r = log(d)[0]
            self.assertEqual(r["status"], "unavailable")
            self.assertIsNone(r["candidate"])

    def test_matches_the_benchmark_scorer(self):
        import numpy as np
        m = model()
        m["med"] = [float(i) for i in range(len(NAMES))]
        m["scale"] = [2.0 + i for i in range(len(NAMES))]
        m["ref"] = [1.0 + 0.1 * i for i in range(len(NAMES))]
        vals = {n: float(3 * i + 1) for i, n in enumerate(NAMES)}
        obs = {n: True for n in NAMES}
        got = T._score(m, vals, obs, NAMES)
        x = np.array([vals[n] for n in NAMES]); z = np.abs((x - np.array(m["med"])) / np.array(m["scale"])) / np.array(m["ref"])
        self.assertAlmostEqual(got, float(z.max()), places=9)

    def test_never_raises_on_garbage(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d)
            t.add("e", None)
            t.add("e", {"type": 5})
            t.note("nope", "x", None)
            t.note("e", float("nan"), True)
            t._close("none", 0)

    def test_kill_switch_stops_it(self):
        with tempfile.TemporaryDirectory() as d:
            t = tap_in(d)
            t.add("e", {"type": "exec", "comm": "a", "machine_id": "vm", "pid": 2, "ppid": 1})
            self.assertTrue(t.enabled)
            t.add("e", {"type": "exec", "comm": "a", "machine_id": "vm", "pid": 3, "ppid": 1})
            os.remove(os.path.join(d, "ENABLED"))
            t._checked = 0.0
            self.assertFalse(t.enabled)
            t.note("e", 0.1, False); t._close("vm", time.time() + 20)
            self.assertEqual(log(d), [])

    def test_imports_nothing_from_the_action_path(self):
        import ast
        tree = ast.parse(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "shadow_tap.py")).read())
        mods = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods += [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                mods.append(n.module or "")
        for m in mods:
            for bad in ("gcrf", "control", "alert", "forward"):
                self.assertNotIn(bad, m)


if __name__ == "__main__":
    unittest.main()
