import json
import os
import shutil
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import beacon_sequences as BS
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie.test_gie_family_eval import HOST, ROOT, T0, write
from model_pipeline.gie.test_gie_research_eval import _test_scenario

NS = 1_000_000_000


def conn(t, comm, pid, ppid, dest, uid, agent=True, **kw):
    e = {"wall": t, "type": "connect", "comm": comm, "pid": pid, "ppid": ppid, "machine_id": HOST, "event_uuid": uid, "daddr": dest}
    if agent:
        e["ts"] = int(t * NS)
    e.update(kw)
    return e


def ex(t, comm, pid, ppid, uid, args=""):
    return {"wall": t, "type": "exec", "comm": comm, "pid": pid, "ppid": ppid, "machine_id": HOST, "event_uuid": uid, "path": "/usr/bin/" + comm, "args": args, "ts": int(t * NS)}


class Extract(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        rng = np.random.default_rng(1)
        n = [0]

        def u():
            n[0] += 1
            return "e%d" % n[0]

        base = []
        for i in range(80):                                   # a baseline timer: one program, one destination, every 30 s with jitter
            base.append(conn(T0 + 10 + i * 30 + rng.uniform(-2, 2), "updater", 500, 1, "10.0.0.5:443", u()))
        for i in range(6):                                    # irregular browsing
            base.append(conn(T0 + 20 + float(rng.uniform(0, 2400)), "browser", 600, 1, "10.0.0.9:80", u()))
        base.sort(key=lambda e: e["wall"])
        self.tr_ev, self.tr_cap = os.path.join(self.d, "tr.jsonl"), os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, base)
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 2500}])
        E0 = T0 + 100000
        ev = [ex(E0 + 99, "python3", 9100, ROOT, u(), "python3 -c beacon")]
        for i in range(20):                                   # attack: process tree of the runner, a new destination every 5 s
            ev.append(conn(E0 + 100 + i * 5 + rng.uniform(-0.3, 0.3), "python3", 9100, ROOT, "192.168.5.5:9000", u()))
        for i in range(10):                                   # ambient: another process, same time
            ev.append(conn(E0 + 100 + i * 7, "other", 777, 1, "10.0.0.7:22", u()))
        for i in range(3):                                    # a split: two bursts of one flow, 400 s apart (more than 120 s)
            ev.append(conn(E0 + 520 + i * 5, "svc", 800, 1, "10.0.0.8:1", u()))
            ev.append(conn(E0 + 1000 + i * 5, "svc", 800, 1, "10.0.0.8:1", u(), coalesced=4))
        ev.sort(key=lambda e: e["wall"])
        self.ev_ev, self.ev_cap = os.path.join(self.d, "ev.jsonl"), os.path.join(self.d, "evc.jsonl")
        write(self.ev_ev, ev)
        write(self.ev_cap, [{"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + 90, "scenario_id": "sim_beacon", "run_id": "r1", "pid": ROOT},
                            {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + 200, "scenario_id": "sim_beacon", "run_id": "r1"},
                            {"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + 500, "scenario_id": "benign_browse", "run_id": "r2", "pid": 1},
                            {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + 1500, "scenario_id": "benign_browse", "run_id": "r2"}])
        self.E0 = E0

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_episodes_are_labelled_by_the_runner_tree_ambient_is_dropped_and_gaps_split(self):
        h, eps = BS.extract(self.ev_ev, self.ev_cap, HOST, "linux", "eval")
        att = [e for e in eps if e["kind"] == "attack"]
        self.assertEqual(len(att), 1)
        self.assertEqual(att[0]["n"], 20)
        self.assertEqual(att[0]["behaviour"], "beacon")
        self.assertEqual(att[0]["dest"], "192.168.*")                          # a private address is its network, as in the flow code
        self.assertEqual(h["stats"]["ambient"], 10)
        self.assertFalse([e for e in eps if e["prog"].startswith("other")])      # ambient connections are never an episode
        g = BS.gaps(att[0], 20)
        self.assertTrue(np.all(np.abs(g - 5) < 0.7))
        self.assertEqual(att[0]["t"][0], 0.0)
        svc = [e for e in eps if e["prog"].startswith("svc")]
        self.assertEqual(len(svc), 2)                                           # 3 + 3 connections 500 s apart: two episodes of 3
        self.assertEqual(sorted(e["n"] for e in svc), [3, 3])
        self.assertEqual(sorted(e["coalesced"] for e in svc), [0, 9])           # coalesced bursts are counted, not expanded
        self.assertTrue(all(e["clock"] == "agent" for e in eps))

    def test_baseline_holds_the_timer_and_a_missing_agent_clock_falls_back_to_wall(self):
        h, eps = BS.extract(self.tr_ev, self.tr_cap, HOST, "linux", "baseline")
        upd = [e for e in eps if e["prog"].startswith("updater")]
        self.assertEqual(len(upd), 1)
        self.assertEqual(upd[0]["kind"], "baseline")
        self.assertAlmostEqual(float(np.median(BS.gaps(upd[0], 16))), 30.0, delta=4)
        rows = [json.loads(x) for x in open(self.tr_ev)]
        for r in rows:
            r.pop("ts", None)
        p = os.path.join(self.d, "noagent.jsonl")
        write(p, rows)
        h2, eps2 = BS.extract(p, self.tr_cap, HOST, "linux", "baseline")
        self.assertTrue(all(e["clock"] == "wall" for e in eps2))
        self.assertEqual(h2["stats"]["no_agent_time"], h2["stats"]["connect_events"])

    def test_test_split_is_refused_overwrite_is_refused_sources_untouched(self):
        sid = _test_scenario()
        cap = os.path.join(self.d, "t.jsonl")
        write(cap, [{"kind": "run_start", "host": HOST, "platform": "windows", "t": T0, "scenario_id": sid, "run_id": "t1", "pid": 1}, {"kind": "run_end", "host": HOST, "platform": "windows", "t": T0 + 60, "scenario_id": sid, "run_id": "t1"}])
        with self.assertRaises(RC.CacheError):
            BS.extract(self.ev_ev, cap, HOST, "windows", "eval")
        before = {p: RC.file_sha256(p) for p in (self.ev_ev, self.ev_cap)}
        out = os.path.join(self.d, "e.flowseq.jsonl")
        BS.build(self.ev_ev, self.ev_cap, HOST, "linux", "eval", out)
        with self.assertRaises(RC.CacheError):
            BS.build(self.ev_ev, self.ev_cap, HOST, "linux", "eval", out)
        with self.assertRaises(RC.CacheError):
            BS.build(self.ev_ev, self.ev_cap, HOST, "linux", "eval", self.ev_ev, force=True)
        self.assertEqual({p: RC.file_sha256(p) for p in before}, before)
        h, eps = BS.load(out)
        self.assertEqual(len(eps), h["n_episodes"])


def ep(kind, run, sid, gaps_, wall=0.0, prog="p", dest="d", p_start=None):
    t = [0.0]
    for g in gaps_:
        t.append(t[-1] + g)
    return {"run_id": run, "scenario_id": sid, "p_start": wall if p_start is None else p_start, "p_end": wall + 1000, "label": "malicious" if kind == "attack" else "benign", "kind": kind, "prog": prog, "dest": dest,
            "n": len(t), "clock": "agent", "t": t, "wall_start": wall, "coalesced": 0, "interpreter": "native", "behaviour": "beacon"}


def hdr(role, host="h", t0=0.0, t1=1e5, sha="a"):
    return {"schema": BS.SCHEMA, "role": role, "host": host, "platform": "linux", "t0": t0, "t1": t1, "events": {"sha256": sha, "size": 1}, "capture": {"sha256": sha, "size": 1}, "git_sha": "x",
            "stats": {"ambient": 0}, "n_episodes": 0, "counts": {}}


def cache(path, role, eps, **kw):
    h = hdr(role, **kw)
    h["n_episodes"] = len(eps)
    write(path, [h] + eps)


class Analysis(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.rng = np.random.default_rng(5)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def baseline(self):
        out = []
        rng = np.random.default_rng(99)                          # the same baseline every time it is built
        for i in range(60):
            g = np.exp(rng.normal(np.log(20), 0.9, 15))
            out.append(ep("baseline", "b", "baseline_clean", g, wall=i * 600.0, prog="updater%d" % (i % 5), dest="x", p_start=0.0))
        return out

    def evalset(self, attack_gaps, benign_gaps, runs=8, novel=True):
        out = []
        for r in range(runs):
            out.append(ep("attack", "a%d" % r, "sim_beacon", attack_gaps(), wall=1e6 + r * 1000, prog="evil%d" % r, dest="e"))
            out.append(ep("benign", "c%d" % r, "benign_browse", benign_gaps(), wall=1e6 + 500 + r * 1000, prog="web%d" % r, dest="w"))
        return out

    def go(self, ev, seeds=(7, 11), boot=40):
        bp, ep_ = os.path.join(self.d, "b.jsonl"), os.path.join(self.d, "e.jsonl")
        cache(bp, "baseline", self.baseline(), sha="a")
        cache(ep_, "eval", ev, sha="b", t0=1e6, t1=2e6)
        return BS.run(bp, ep_, seeds=seeds, boot=boot, prefixes=(4, 8, 12))

    def test_a_regular_timer_is_found_by_the_periodicity_statistics_and_temporal_information_is_shown(self):
        r = self.rng
        # the attack's gaps (20 s) sit inside the baseline's range, so the level of a gap does not give it away: only how regular the sequence is
        res = self.go(self.evalset(lambda: 20 * (1 + r.uniform(-0.01, 0.01, 14)), lambda: np.exp(r.normal(np.log(20), 0.9, 14))))
        s = res["scorers"]["12"]
        self.assertGreater(s["cv_regularity"]["auroc"], 0.95)
        self.assertGreater(s["band_share"]["auroc"], 0.9)
        self.assertAlmostEqual(s["novel_pair"]["auroc"], 0.5, places=6)         # both sides are new pairs: novelty cannot tell them apart
        self.assertTrue(res["verdict"]["temporal_information_shown"])
        self.assertIn("SHOWN", " ".join(res["verdict"]["per_prefix"]))

    def test_when_attack_and_benign_gaps_look_alike_temporal_information_is_not_shown(self):
        r = self.rng
        res = self.go(self.evalset(lambda: np.exp(r.normal(np.log(20), 0.9, 14)), lambda: np.exp(r.normal(np.log(20), 0.9, 14))))
        self.assertFalse(res["verdict"]["temporal_information_shown"])
        self.assertLess(abs(res["scorers"]["12"]["cv_regularity"]["auroc"] - 0.5), 0.3)

    def test_short_episodes_are_listed_unscorable_never_counted_as_benign_or_detected(self):
        r = self.rng
        ev = self.evalset(lambda: 5 + r.uniform(-0.2, 0.2, 14), lambda: np.exp(r.normal(np.log(20), 0.9, 14)))
        ev.append(ep("benign", "poll", "benign_health_poll_cmd", [5.0] * 5, wall=3e6, prog="curl", dest="lan"))     # 6 calls at a fixed 5 s: fewer than 8
        res = self.go(ev)
        self.assertEqual(res["scorers"]["4"]["episodes_scorable"]["benign"], 9)
        self.assertEqual(res["scorers"]["8"]["episodes_scorable"]["benign"], 8)
        self.assertEqual(res["scorers"]["12"]["episodes_scorable"]["benign"], 8)

    def test_scorers_never_read_a_label(self):
        r = self.rng
        ev = self.evalset(lambda: 5 + r.uniform(-0.2, 0.2, 14), lambda: np.exp(r.normal(np.log(20), 0.9, 14)))
        a = self.go(ev, boot=0)
        flipped = [dict(e, kind=("benign" if e["kind"] == "attack" else "attack")) for e in ev]
        b = self.go(flipped, boot=0)
        for nm in ("cv_regularity", "band_share", "gap_mahalanobis", "ewma_gap_mahalanobis", "snn", "zero_rec", "reset_each", "shuffled_gaps"):
            self.assertAlmostEqual(a["scorers"]["12"][nm]["auroc"] + b["scorers"]["12"][nm]["auroc"], 1.0, places=6, msg=nm)

    def test_too_few_baseline_repeats_is_blocked_not_guessed(self):
        bp, ep_ = os.path.join(self.d, "b.jsonl"), os.path.join(self.d, "e.jsonl")
        cache(bp, "baseline", [ep("baseline", "b", "baseline_clean", [5.0, 5.0], wall=0.0)], sha="a")
        cache(ep_, "eval", [ep("attack", "a", "sim_beacon", [5.0] * 10, wall=1e6)], sha="b", t0=1e6)
        with self.assertRaises(RC.CacheError) as c:
            BS.run(bp, ep_, seeds=(7,), boot=0, prefixes=(4,))
        self.assertIn("BLOCKED", str(c.exception))

    def test_same_events_file_or_other_platform_is_refused(self):
        bp, ep_ = os.path.join(self.d, "b.jsonl"), os.path.join(self.d, "e.jsonl")
        cache(bp, "baseline", self.baseline(), sha="same")
        cache(ep_, "eval", [ep("attack", "a", "sim_beacon", [5.0] * 10, wall=1e6)], sha="same")
        with self.assertRaises(RC.CacheError):
            BS.run(bp, ep_, seeds=(7,), boot=0, prefixes=(4,))

    def test_snn_controls_share_the_input_and_zero_rec_has_no_recurrence_reset_each_no_memory(self):
        gs = BS.GapStats().fit(self.baseline())
        e = ep("attack", "a", "sim_beacon", [5.0, 6.0, 4.0, 5.0, 9.0, 5.0], wall=0.0)
        zr = BS.SnnGap("zero_rec", 7)
        self.assertFalse(zr.res.W.any())
        full, re_ = BS.SnnGap("snn", 7), BS.SnnGap("reset_each", 7)
        for m in (full, zr, re_):
            m.gs = gs
        S_full, S_re = full._states(e), re_._states(e)
        # reset_each: every step is the first step of a fresh reservoir, so it equals the full model's first-step response to the same input
        first = BS.SnnGap("snn", 7)
        first.gs = gs
        z = gs.z(BS.step_features(BS.gaps(e)))
        first.res.reset()
        self.assertTrue(np.allclose(S_re[3], np.log1p(first.res.step(z[3]))))
        self.assertFalse(np.allclose(S_full[3], S_re[3]))                       # memory changes the state
        # shuffled_gaps uses the same gaps in another order
        sh = BS.SnnGap("shuffled_gaps", 7)
        sh.gs = gs
        self.assertEqual(sh._states(e).shape, S_full.shape)

    def test_prefix_score_is_the_step_after_the_nth_connection_and_nan_when_short(self):
        class M:
            @staticmethod
            def fn(e):
                return np.arange(1, e["n"], dtype=float)                           # step i has value i (i = gap index, 1-based)
        eps = [ep("attack", "a", "s", [1.0] * 9), ep("attack", "b", "s", [1.0] * 3)]
        out = BS.prefix_scores(M.fn, eps, 8)
        self.assertEqual(out[0], 7.0)                                              # 8 connections = 7 gaps = the 7th step
        self.assertTrue(np.isnan(out[1]))

    def test_cli_writes_report_once(self):
        r = self.rng
        bp, ep_ = os.path.join(self.d, "b.jsonl"), os.path.join(self.d, "e.jsonl")
        cache(bp, "baseline", self.baseline(), sha="a")
        cache(ep_, "eval", self.evalset(lambda: 5 + r.uniform(-0.2, 0.2, 14), lambda: np.exp(r.normal(np.log(20), 0.9, 14))), sha="b", t0=1e6)
        j = os.path.join(self.d, "c.json")
        self.assertEqual(BS.main(["run", "--base", bp, "--eval", ep_, "--boot", "20", "--json", j]), 0)
        self.assertEqual(BS.main(["run", "--base", bp, "--eval", ep_, "--boot", "20", "--json", j]), 2)
        self.assertEqual(json.load(open(j))["experiment"], "C")


if __name__ == "__main__":
    unittest.main()
