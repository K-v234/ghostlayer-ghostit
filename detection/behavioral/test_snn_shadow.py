"""SNN shadow scorer: off unless enabled, scores exactly like the offline model, resets at a gap, only for named machines, never raises.
Run: cd detection/behavioral && GHOST_INTERNAL_SECRET=x PYTHONPATH=../.. python3 -m unittest test_snn_shadow"""
import ast, json, os, sys, tempfile, unittest

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import snn_shadow as S
import shadow_tap as T
from snn.train import train
from snn.model import SNNModel

TYPES = ["exec", "connect", "write", "open", "unlink"]


def write_features(path, n=620, seed=1):
    rng = np.random.default_rng(seed)
    with open(path, "w") as f:
        for b in range(1000, 1000 + n):
            for t in TYPES:
                f.write("%d\t%s\t%d\n" % (b, t, rng.poisson(8 if t != "unlink" else 1)))
            f.write("%d\t_uniq_comm\t%d\n%d\t_uniq_pid\t%d\n" % (b, rng.integers(3, 7), b, rng.integers(5, 15)))


def install(d, machines="vm", mode_weighted=False, enable=True):
    feat = os.path.join(d, "f.tsv"); write_features(feat)
    os.makedirs(os.path.join(d, "snn"), exist_ok=True)
    res = train([feat], weighted=mode_weighted, out=os.path.join(d, "snn", "model"))
    open(os.path.join(d, "snn", "machines"), "w").write(machines)
    if enable:
        open(os.path.join(d, "ENABLED"), "w").write("")
    return res


def shadow(d):
    s = S.SnnShadow(d); s._checked = 0.0
    return s


def log(d):
    p = os.path.join(d, "snn", "snn_shadow_log.jsonl")
    return [json.loads(x) for x in open(p)] if os.path.exists(p) else []


def ev(t="exec", m="vm", comm="a", pid=1, **kw):
    e = {"type": t, "machine_id": m, "comm": comm, "pid": pid}; e.update(kw); return e


def bucket(s, b, events):
    for e in events:
        s.add(e, now=b * 10 + 1.0)


class Basics(unittest.TestCase):
    def test_off_without_enabled_file(self):
        with tempfile.TemporaryDirectory() as d:
            install(d, enable=False); s = shadow(d)
            bucket(s, 100, [ev()]); bucket(s, 101, [ev()])
            self.assertEqual(log(d), [])

    def test_off_without_machines_file_and_unnamed_machine_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            install(d, machines="other"); s = shadow(d)
            bucket(s, 100, [ev()]); bucket(s, 101, [ev()])
            self.assertEqual(log(d), [])
            os.remove(os.path.join(d, "snn", "machines")); s = shadow(d)
            bucket(s, 100, [ev()]); bucket(s, 101, [ev()])
            self.assertEqual(log(d), [])

    def test_tampered_model_turns_it_off_without_raising(self):
        with tempfile.TemporaryDirectory() as d:
            install(d)
            raw = open(os.path.join(d, "snn", "model.npz"), "rb").read()
            open(os.path.join(d, "snn", "model.npz"), "wb").write(raw[:-5] + b"xxxxx")
            s = shadow(d); bucket(s, 100, [ev()]); bucket(s, 101, [ev()])
            self.assertEqual(log(d), []); self.assertIn("Error", s.error or "")

    def test_garbage_events_never_raise(self):
        with tempfile.TemporaryDirectory() as d:
            install(d); s = shadow(d)
            for e in (None, 5, {}, {"machine_id": "vm", "type": None, "pid": object()}, {"machine_id": "vm", "coalesced": "x"}):
                s.add(e, now=1000.0); s.note("vm", "bad", True); s.note(None, 1, 1)
            s.add(ev(), now=1010.0)

    def test_kill_switch_stops_it(self):
        with tempfile.TemporaryDirectory() as d:
            install(d); s = shadow(d)
            bucket(s, 100, [ev()]); bucket(s, 101, [ev()])
            n = len(log(d)); self.assertEqual(n, 1)
            os.remove(os.path.join(d, "ENABLED")); s._checked = 0.0
            bucket(s, 102, [ev()]); bucket(s, 103, [ev()])
            self.assertEqual(len(log(d)), n)


class Scoring(unittest.TestCase):
    def test_live_scores_equal_offline_model_on_the_same_vectors(self):
        with tempfile.TemporaryDirectory() as d:
            res = install(d); s = shadow(d)
            feats = res["features"]; known = feats[:-3]
            ref = SNNModel.load(os.path.join(d, "snn", "model"), n_in=len(feats)); expect = []
            plan = [{"exec": 5, "connect": 7}, {"write": 20, "open": 3}, {"exec": 40, "connect": 90, "unlink": 12}, {"open": 2}]
            for i, p in enumerate(plan):
                evs = []; comms = set(); pids = set()
                for t, n in p.items():
                    for k in range(n):
                        evs.append(ev(t, comm="c%d" % (k % 3), pid=k % 5))
                for e in evs: comms.add(e["comm"]); pids.add(str(e["pid"]))
                x = [float(p.get(f, 0)) for f in known] + [0.0, float(len(comms)), float(len(pids))]
                expect.append(ref.score_step(np.asarray(x)))
                bucket(s, 200 + i, evs)
            bucket(s, 300, [ev()])            # closes the last planned bucket
            got = [r["score"] for r in log(d)]
            self.assertEqual(len(got), len(plan))
            for g, e in zip(got, expect):
                self.assertAlmostEqual(g, e, places=5)

    def test_gap_longer_than_six_buckets_resets_state(self):
        with tempfile.TemporaryDirectory() as d:
            install(d); s = shadow(d)
            heavy = [ev("exec", pid=i) for i in range(200)]
            bucket(s, 400, heavy); bucket(s, 401, heavy); bucket(s, 402, [ev()])      # build up state, then a quiet bucket
            bucket(s, 500, [ev()]); bucket(s, 501, [ev()])                              # long gap, then quiet
            rows = log(d)
            after_gap = [r for r in rows if r["t"] == 5000][0]["score"]
            # the same single quiet bucket scored by a fresh model must give the same value
            m = SNNModel.load(os.path.join(d, "snn", "model"), n_in=len(s.meta["features"]))
            known = s.meta["features"][:-3]
            x = [1.0 if f == "exec" else 0.0 for f in known] + [0.0, 1.0, 1.0]
            self.assertAlmostEqual(after_gap, m.score_step(np.asarray(x)), places=5)

    def test_coalesced_counting_follows_model_meta(self):
        with tempfile.TemporaryDirectory() as d:
            install(d, mode_weighted=True); s = shadow(d)
            bucket(s, 100, [ev("connect", coalesced=50)]); bucket(s, 101, [ev()])
            self.assertEqual(log(d)[0]["events"], 50)
        with tempfile.TemporaryDirectory() as d:
            install(d, mode_weighted=False); s = shadow(d)
            bucket(s, 100, [ev("connect", coalesced=50)]); bucket(s, 101, [ev()])
            self.assertEqual(log(d)[0]["events"], 1)

    def test_live_detector_result_is_recorded_beside_the_score(self):
        with tempfile.TemporaryDirectory() as d:
            install(d); s = shadow(d)
            bucket(s, 100, [ev()]); s.note("vm", 3.5, True); bucket(s, 101, [ev()])
            r = log(d)[0]; self.assertEqual((r["live_max"], r["live_alerts"]), (3.5, 1))


class Tap(unittest.TestCase):
    def test_tap_feeds_snn_even_without_a_feature_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            install(d)
            t = T.ShadowTap(directory=d); t.snn._checked = 0.0
            t.add("e1", ev()); t.snn.add(ev(), now=1.0)
            self.assertIsNotNone(t.snn)

    def test_no_imports_of_action_code(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "snn_shadow.py")).read()
        bad = []
        for n in ast.walk(ast.parse(src)):
            mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            bad += [m for m in mods if m.split(".")[0] in ("gcrf", "control", "alert", "alert_engine", "requests", "subprocess", "socket")]
        self.assertEqual(bad, [])


class Trainer(unittest.TestCase):
    def test_refuses_too_little_data_and_drops_attack_runs(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "f.tsv"); write_features(f, n=100)
            with self.assertRaises(SystemExit): train([f], out=os.path.join(d, "m"))
            write_features(f, n=620)
            runs = [{"start": 1000 * 10 + 100, "end": 1000 * 10 + 400, "kind": "adversarial", "name": "x"}]
            r = train([f], runs=runs, out=os.path.join(d, "m"))
            self.assertLess(r["buckets"], 620)
            self.assertEqual(r["artifact"]["meta"]["count_mode"], "rows")
            self.assertGreater(r["artifact"]["meta"]["threshold"], 0)


if __name__ == "__main__":
    unittest.main()
