import json
import math
import os
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import family_eval as F

T0 = 1_700_000_000
HOST = "h1"
ROOT = 9000


def mk_events(rng, start, buckets, attack_buckets=(), runner_root=ROOT, uniq=[0]):
    """Busy platform: family 'busy' starts 100-300 programs a window; family 'cron' starts 1; 'agent' connects to one place.
    Attack: family 'cron' starts 60 programs in the windows listed, from the runner's tree."""
    ev = []

    def add(t, typ, comm, pid, ppid, **kw):
        uniq[0] += 1
        d = {"wall": t, "type": typ, "comm": comm, "pid": pid, "ppid": ppid, "machine_id": HOST, "event_uuid": "u%d" % uniq[0]}
        d.update(kw)
        ev.append(d)

    pid = 20000
    for b in range(buckets):
        base = start + b * F.WINDOW_S
        for _ in range(int(rng.integers(100, 301))):
            pid += 1
            add(base + rng.uniform(0, 14), "exec", "busy", pid, 1, path="/usr/bin/x")
        pid += 1
        add(base + 1, "exec", "cron", pid, 1, path="/usr/bin/y")
        add(base + 2, "connect", "agent", 500, 1, daddr="10.0.0.1:443")
        if b in attack_buckets:
            for k in range(60):
                pid += 1
                add(base + 3 + k * 0.1, "exec", "cron", pid, runner_root, path="/usr/bin/z")
    ev.sort(key=lambda e: e["wall"])
    return ev


def write(path, rows):
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


class FamilyEval(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        rng = np.random.default_rng(3)
        self.tr_ev = os.path.join(self.d, "tr.jsonl")
        self.tr_cap = os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, mk_events(rng, T0, 160))
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 160 * 15 + 1}])
        # eval: 60 benign windows, then a malicious run (windows 60-69, attack in 62,64,66), then 40 more benign
        self.ev_ev = os.path.join(self.d, "ev.jsonl")
        self.ev_cap = os.path.join(self.d, "evc.jsonl")
        E0 = T0 + 100000
        write(self.ev_ev, mk_events(np.random.default_rng(4), E0, 120, attack_buckets=(62, 64, 66)))
        self.E0 = E0
        write(self.ev_cap, [
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 - 1},
            {"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + 60 * 15 + 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1", "pid": ROOT},
            {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + 70 * 15 - 0.5, "scenario_id": "sim_lolbin_chain", "run_id": "r1"},
            {"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0 + 90 * 15 + 0.5}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 120 * 15 - 0.5}])

    def run_eval(self, budgets=(50,)):
        st = F.train(self.tr_ev, self.tr_cap, HOST)
        return st, F.evaluate(st, self.ev_ev, self.ev_cap, HOST, list(budgets))

    def test_attack_buried_in_a_busy_host_is_found_per_family_not_per_host(self):
        _, r = self.run_eval()
        b = r["budgets"]["50"]
        self.assertGreaterEqual(b["family"]["runs_detected"], 1)
        self.assertEqual(b["host"]["runs_detected"], 0)
        self.assertEqual(b["host_old"]["runs_detected"], 0)
        self.assertEqual(b["family"]["runs_detected_and_attributed"], 1)       # the flagged program was the one the runner started
        self.assertLessEqual(b["family"]["attack_windows_flagged"], 5)

    def test_ranking_view_and_novelty_items_are_reported(self):
        _, r = self.run_eval((25,))
        v = r["ranking"]["25"]
        self.assertGreaterEqual(v["family"]["runs_detected"], 1)
        self.assertEqual(v["host"]["runs_detected"], 0)
        self.assertLessEqual(v["family"]["benign_false_alarms_per_day"], 25 + 1e-9)
        self.assertIn("host_old_equals_host", r)
        txt = F.render(r)
        self.assertIn("RANKING VIEW", txt)
        self.assertIn("first-seen item", txt)
        self.assertIsInstance(r["novelty_top_items_in_benign"], list)

    def test_signal_check_says_what_the_runner_emitted_and_which_feature_moved(self):
        _, r = self.run_eval((25,))
        v = r["signals"]["sim_lolbin_chain"]
        self.assertEqual(v["runner_events"], 180)
        self.assertEqual(dict(v["by_type"])["exec"], 180)
        self.assertEqual(v["mapped_share"], 1.0)
        self.assertEqual(v["by_program"][0][0], "cron")
        top = v["busiest_program_top_feature"][0]
        self.assertEqual(top["program"], "cron")
        self.assertIn(top["feature"], ("proc_spawn_rate", "proc_spawn_diversity"))
        self.assertGreater(top["median_ratio"], 5)
        self.assertIn("SIGNAL CHECK", F.render(r))

    def test_a_private_destination_is_its_network_not_its_machine(self):
        self.assertEqual(F._dest({"daddr": "172.18.0.19:443"}), "172.18.*")
        self.assertEqual(F._dest({"daddr": "172.18.0.5"}), "172.18.*")
        self.assertEqual(F._dest({"daddr": "192.168.154.130:22"}), "192.168.*")
        self.assertEqual(F._dest({"daddr": "10.1.2.3"}), "10.1.*")
        self.assertEqual(F._dest({"daddr": "8.8.8.8:53"}), "8.8.8.8")          # a public address keeps its identity
        self.assertEqual(F._dest({"daddr": "172.40.0.1"}), "172.40.0.1")       # 172.40 is not private

    def test_alert_budget_is_kept_on_calibration_and_reported_honestly_on_eval(self):
        st, r = self.run_eval((50, 400))
        for N in (50, 400):
            for s in F.SCORERS:
                v = r["budgets"][str(N)][s]
                self.assertLessEqual(v["calibration_alerts_per_day"], N + 1e-9)
        self.assertAlmostEqual(r["resolution_per_day"], 86400 / st["cal_span_s"])

    def test_threshold_for_budget(self):
        s = [5.0, 4.0, 3.0, 2.0, 1.0]
        thr, rate = F.threshold_for_budget(s, 5 * 15.0, 0)          # nothing allowed: above the maximum
        self.assertEqual(thr, 5.0)
        self.assertEqual(rate, 0.0)
        thr, rate = F.threshold_for_budget(s, 86400.0, 2)           # two a day over one day
        self.assertEqual(thr, 3.0)
        self.assertEqual(rate, 2.0)
        thr, _ = F.threshold_for_budget(s, 86400.0, 100)            # budget larger than the data: everything may alert
        self.assertLess(thr, 1.0)
        self.assertEqual(F.threshold_for_budget([], 10, 5), (None, None))
        self.assertEqual(F.threshold_for_budget([float("nan")], 10, 5), (None, None))

    def test_an_always_zero_feature_scores_by_events_not_by_infinity(self):
        X = np.zeros((100, 3)); X[:, 0] = np.random.default_rng(1).normal(100, 10, 100)
        M = np.ones_like(X, dtype=bool)
        q = np.array([1.0, 4.0, 1.0])
        z = F.Zscorer().fit(X, M, q)
        s = z.score(np.array([100.0, 8.0, 0.0]), np.ones(3, bool))   # two events' worth on the always-zero feature
        self.assertLess(s, 5.0)
        self.assertGreater(s, 0.5)
        old = __import__("model_pipeline.gie.bench", fromlist=["x"]).FeatureCalibratedZ().fit(X, M)
        self.assertGreater(old.score(np.array([[100.0, 8.0, 0.0]]), M[:1])[0], 1000)   # the current scorer's problem, for the record

    def test_a_family_with_little_history_is_judged_by_the_population(self):
        z = F.FamilyModel(min_windows=30)
        rng = np.random.default_rng(2)
        fam = {"big": [(np.array([rng.normal(10, 1)]), np.array([True])) for _ in range(60)], "tiny": [(np.array([50.0]), np.array([True])) for _ in range(3)]}
        z.fit(fam, np.array([0.5]))
        self.assertIn("big", z.own)
        self.assertNotIn("tiny", z.own)
        self.assertEqual(z.score("never_seen", np.array([10.0]), np.array([True])), z.pop.score(np.array([10.0]), np.array([True])))

    def test_novelty_counts_first_seen_once_and_frozen_copy_does_not_learn(self):
        n = F.Novelty()
        b = F.Bucket(0, 0.0)
        b.pairs, b.dests = {("sh", "curl")}, {("curl", "1.2.3.4")}
        self.assertEqual(n.score(b), 2.0)
        n.learn(b)
        self.assertEqual(n.score(b), 0.0)
        fz = n.freeze_copy()
        b2 = F.Bucket(1, 15.0)
        b2.pairs = {("a", "b")}
        self.assertEqual(fz.score(b2), 1.0)
        self.assertEqual(fz.score(b2), 1.0)                       # scoring does not teach it
        fz.learn(F.Bucket(2, 30.0))
        self.assertNotIn(("a", "b"), n.pairs)

    def test_runner_tree_is_only_used_to_label_never_to_score(self):
        st = F.train(self.tr_ev, self.tr_cap, HOST)
        a = F.evaluate(st, self.ev_ev, self.ev_cap, HOST, [50])
        cap2 = os.path.join(self.d, "evc2.jsonl")
        rows = [json.loads(x) for x in open(self.ev_cap)]
        for r in rows:
            if r.get("pid"):
                r["pid"] = 12345                                    # a different runner: no event belongs to its tree
        write(cap2, rows)
        b = F.evaluate(st, self.ev_ev, cap2, HOST, [50])
        self.assertEqual(a["score_digest"], b["score_digest"])
        self.assertEqual(b["budgets"]["50"]["family"]["runs_detected_and_attributed"], 0)

    def test_too_little_baseline_is_refused(self):
        short = os.path.join(self.d, "short.jsonl")
        write(short, mk_events(np.random.default_rng(5), T0, 10))
        cap = os.path.join(self.d, "shc.jsonl")
        write(cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 151}])
        with self.assertRaises(F.C.CaptureError):
            F.train(short, cap, HOST)


def mk_events2(rng, start, nwin, worker=(), attack=(), own=False):
    ev, pid, n = [], 30000, [0]

    def add(t, typ, comm, pid_, ppid, **kw):
        n[0] += 1
        d = {"wall": t, "type": typ, "comm": comm, "pid": pid_, "ppid": ppid, "machine_id": HOST, "event_uuid": "w%d" % n[0]}
        d.update(kw)
        ev.append(d)

    for b in range(nwin):
        base = start + b * F.WINDOW_S
        for _ in range(int(rng.integers(100, 301))):
            pid += 1
            add(base + rng.uniform(0, 14), "exec", "busy", pid, 1, path="/usr/bin/x")
        pid += 1
        add(base + 1, "exec", "cron", pid, 1, path="/usr/bin/y")
        if b in worker:
            for _ in range(int(rng.integers(150, 301))):
                pid += 1
                add(base + rng.uniform(0, 14), "write", "worker", 700, 1, path="/tmp/f%d.dat" % pid)
        if b in attack:
            for k in range(60):
                pid += 1
                add(base + 3 + k * 0.1, "exec", "cron", pid, ROOT, path="/usr/bin/z")
        if own:
            add(base + 5, "exec", "detection:r014", 99, 1, path="/x")
    ev.sort(key=lambda e: e["wall"])
    return ev


class Lowo(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.tr_ev, self.tr_cap = os.path.join(self.d, "tr.jsonl"), os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, mk_events2(np.random.default_rng(3), T0, 160))
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 160 * 15}])
        E0 = T0 + 100000
        cap, worker, attack, w = [], set(), set(), 0
        cap += [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 30 * 15}]
        w = 33
        for sid in ("benign_dev_build", "benign_backup_job"):
            for k in range(4):
                cap += [{"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + w * 15, "scenario_id": sid, "run_id": "%s%d" % (sid, k)},
                        {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + (w + 20) * 15, "scenario_id": sid, "run_id": "%s%d" % (sid, k)}]
                worker |= set(range(w, w + 20))
                w += 23
        cap += [{"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + w * 15, "scenario_id": "sim_lolbin_chain", "run_id": "atk", "pid": ROOT},
                {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + (w + 10) * 15, "scenario_id": "sim_lolbin_chain", "run_id": "atk"}]
        attack |= {w + 2, w + 4, w + 6}
        self.nwin = w + 14
        self.ev_ev, self.ev_cap = os.path.join(self.d, "ev.jsonl"), os.path.join(self.d, "evc.jsonl")
        write(self.ev_ev, mk_events2(np.random.default_rng(4), E0, self.nwin, worker=worker, attack=attack, own=True))
        write(self.ev_cap, cap)

    def parts(self, N=(25,)):
        stats = {}
        base = F.collect_baseline(self.tr_ev, self.tr_cap, HOST, "linux", stats)
        fit, cal = F.split_baseline(base)
        items = F.collect_eval(self.ev_ev, self.ev_cap, HOST, "linux", stats)
        return fit, cal, items, stats

    def test_a_workload_the_quiet_baseline_never_saw_is_what_breaks_the_budget_and_lowo_measures_it(self):
        fit, cal, items, stats = self.parts()
        st = F.fit_state(fit, cal)
        plain = F.evaluate_items(st, items, [25])
        lo = F.lowo(fit, cal, items, [25])
        self.assertEqual(set(lo["workloads"]), {"baseline_clean", "benign_backup_job", "benign_dev_build"})
        pf = plain["budgets"]["25"]["family"]["benign_false_alarms_per_day"]
        lf = lo["budgets"]["25"]["family"]["false_alarms_per_day"]
        self.assertGreater(pf, 500)                 # the quiet baseline has never seen 'worker': nearly every workload window is a false alarm
        self.assertLess(lf, pf / 3)                 # in a fold the other workload has taught the scorer what 'worker' does
        self.assertGreater(lo["budgets"]["25"]["family"]["attack_run_share_by_scenario"]["sim_lolbin_chain"], 0.5)

    def test_the_held_out_workload_is_never_in_its_own_training(self):
        fit, cal, items, _ = self.parts()
        only = [(b, p) for b, p in items if p["scenario_id"] in ("benign_dev_build", "sim_lolbin_chain")]
        lo = F.lowo(fit, cal, only, [25])
        # no other workload exists to teach the scorer what 'worker' does, so the held-out dev build must still look foreign
        self.assertGreater(lo["budgets"]["25"]["family"]["false_alarms_per_day"], 500)

    def test_the_platforms_own_detection_events_are_not_behaviour(self):
        fit, cal, items, stats = self.parts()
        self.assertGreater(stats["own_events_skipped"], 100)
        for b, _ in items:
            self.assertFalse([f for f in b.fams if f.startswith("detection:")])
            self.assertFalse([x for x in b.pairs if x[1].startswith("detection:")])


def mk_flow_events(rng, start, nwin, beacon=(), brute=(), priv=()):
    """A busy host with a regular heartbeat (agent -> 10.0.0.1:443 every window) and an occasional sudo. Attacks: python3 -> 8.8.4.4:443 on a jittered
    20 s timer (beacon windows), ssh -> 10.0.0.5:22 150 times a window (brute windows), sudo 12 times a window (priv windows). Every event has the agent's own clock."""
    ev, n, pid = [], [0], 40000

    def add(t, typ, comm, **kw):
        n[0] += 1
        d = {"wall": t, "ts": t - T0 + 1000.0, "type": typ, "comm": comm, "pid": 800 + n[0] % 5, "ppid": 1, "machine_id": HOST, "event_uuid": "f%d" % n[0]}
        d.update(kw)
        ev.append(d)

    nxt = None
    for b in range(nwin):
        base = start + b * F.WINDOW_S
        for _ in range(int(rng.integers(100, 301))):
            add(base + rng.uniform(0, 14), "exec", "busy", path="/usr/bin/x")
        add(base + 2, "connect", "agent", daddr="10.0.0.1:443")
        if b % 10 == 3:
            add(base + 4, "exec", "sudo", path="/usr/bin/sudo")
        if b in beacon:
            nxt = nxt if nxt is not None else base + 1
            while nxt < base + F.WINDOW_S:
                add(nxt, "connect", "python3", daddr="8.8.4.4:443")
                nxt += 20 + rng.uniform(-1, 1)
        if b in brute:
            for k in range(150):
                add(base + 1 + k * 0.05, "connect", "ssh", daddr="10.0.0.5:22")
        if b in priv:
            for k in range(12):
                add(base + 1 + k * 0.3, "exec", "sudo", path="/usr/bin/sudo")
    ev.sort(key=lambda e: e["wall"])
    return ev


class Flow(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.tr_ev, self.tr_cap = os.path.join(self.d, "tr.jsonl"), os.path.join(self.d, "trc.jsonl")
        write(self.tr_ev, mk_flow_events(np.random.default_rng(3), T0, 200))
        write(self.tr_cap, [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": T0}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": T0 + 200 * 15}])
        E0 = T0 + 100000
        beacon, brute, priv = set(range(36, 56)), set(range(60, 65)), set(range(69, 74))
        cap = [{"kind": "baseline_start", "host": HOST, "platform": "linux", "t": E0}, {"kind": "baseline_end", "host": HOST, "platform": "linux", "t": E0 + 33 * 15}]
        for sid, rid, a, z in (("sim_beacon", "rb", 36, 56), ("sim_auth_bruteforce", "ra", 60, 65), ("sim_priv_misuse", "rp", 69, 74)):
            cap += [{"kind": "run_start", "host": HOST, "platform": "linux", "t": E0 + a * 15, "scenario_id": sid, "run_id": rid},
                    {"kind": "run_end", "host": HOST, "platform": "linux", "t": E0 + z * 15, "scenario_id": sid, "run_id": rid}]
        self.ev_ev, self.ev_cap = os.path.join(self.d, "ev.jsonl"), os.path.join(self.d, "evc.jsonl")
        write(self.ev_ev, mk_flow_events(np.random.default_rng(4), E0, 80, beacon=beacon, brute=brute, priv=priv))
        write(self.ev_cap, cap)

    def test_flow_scorer_finds_a_new_timer_a_repeated_flow_and_identity_tools_without_flagging_a_known_heartbeat(self):
        st = F.train(self.tr_ev, self.tr_cap, HOST)
        self.assertIn(("agent", "10.0.*"), st["flow"].known_periodic)
        r = F.evaluate(st, self.ev_ev, self.ev_cap, HOST, [25])
        v = r["budgets"]["25"]["flow"]
        self.assertEqual(v["by_scenario"], {"sim_auth_bruteforce": "1/1", "sim_beacon": "1/1", "sim_priv_misuse": "1/1"})
        self.assertEqual(v["benign_false_alarms"], 0)

    def test_flow_debug_names_each_group_and_its_parts(self):
        st = F.train(self.tr_ev, self.tr_cap, HOST)
        out = F.flow_debug(st, F.collect_eval(self.ev_ev, self.ev_cap, HOST), 25)
        self.assertIn("ATTACK sim_beacon", out)
        self.assertIn("winning part", out)

    def test_a_pair_is_a_program_and_a_destination_not_the_host(self):
        m = F.FlowModel()
        b = F.Bucket(0, 0.0)
        b.beacon = {("python3", "8.8.4.4"): (10, 0.1), ("curl", "1.1.1.1"): (10, 0.9)}
        self.assertEqual(set(F.FlowModel.beacon_pairs(b)), {("python3", "8.8.4.4")})            # an irregular pair is not a beacon
        self.assertGreater(m.parts(b)[0]["beacon"], 0.0)
        m.known_periodic = {("python3", "8.8.4.4")}
        self.assertEqual(m.parts(b)[0]["beacon"], 0.0)                                          # already regular in the benign data

    def test_a_busy_platform_flow_is_normal_and_only_what_goes_beyond_it_counts(self):
        # real baseline: python3 -> a container made 470,000 connects; a flow's own history is its yardstick, a container's new address does not make it new
        m = F.FlowModel()
        old = F.Bucket(0, 0.0)
        old.flows[("python3", "172.18.*")] = 900
        m.fit([old])
        same = F.Bucket(1, 15.0)
        same.flows[("python3", "172.18.*")] = 900
        self.assertEqual(m.parts(same)[0]["fanin"], 0.0)
        more = F.Bucket(2, 30.0)
        more.flows[("python3", "172.18.*")] = 3000
        self.assertGreater(m.parts(more)[0]["fanin"], 3.0)
        new = F.Bucket(3, 45.0)
        new.flows[("ssh", "10.9.*")] = 150
        self.assertGreater(m.parts(new)[0]["fanin"], 2.1)                                      # a flow never seen counts in full

    def test_an_identity_tool_is_seen_by_its_own_process_and_by_the_exec_that_starts_it(self):
        ev = [{"ts": T0, "ts_agent": 1000.0, "type": "exec", "comm": "bash", "path": "/usr/bin/sudo", "pid": 7, "machine_id": HOST, "event_uuid": "p1"},
              {"ts": T0 + 2, "ts_agent": 1002.0, "type": "prctl", "comm": "su", "pid": 8, "machine_id": HOST, "event_uuid": "p3"},
              {"ts": T0 + 3, "ts_agent": 1003.0, "type": "exec", "comm": "bash", "path": "/usr/bin/ls", "pid": 9, "machine_id": HOST, "event_uuid": "p4"}]
        b = [x for x in F.stream_buckets(iter(ev), HOST, T0, T0 + 3 * F.WINDOW_S, "linux") if x.n][0]
        self.assertEqual(b.priv, 2)                                                            # process 7 (the exec of sudo) and 8 (su's own events), not the unrelated exec

    def test_two_programs_with_one_name_are_two_flows_when_their_command_lines_differ(self):
        def ev(n, ts, typ, comm, pid, **kw):
            d = {"ts": T0 + ts, "ts_agent": 1000.0 + ts, "type": typ, "comm": comm, "pid": pid, "machine_id": HOST, "event_uuid": "i%d" % n}
            d.update(kw)
            return d
        evs = [ev(1, 0, "exec", "bash", 10, file="/usr/bin/python3", args="-c import urllib.request; x"),
               ev(2, 0.5, "exec", "bash", 11, file="/usr/bin/python3", args="-"),
               ev(3, 1, "connect", "python3", 10, daddr="8.8.4.4"), ev(4, 2, "connect", "python3", 11, daddr="8.8.4.4"),
               ev(5, 3, "connect", "python3", 12, daddr="8.8.4.4")]                               # pid 12 was never seen starting: plain name
        b = [x for x in F.stream_buckets(iter(evs), HOST, T0, T0 + 3 * F.WINDOW_S, "linux") if x.flows][0]
        self.assertEqual(set(b.flows), {("python3|-c import urllib.request; x", "8.8.4.4"), ("python3|-", "8.8.4.4"), ("python3", "8.8.4.4")})
        self.assertEqual(F._sig("sleep 17 now"), F._sig("sleep 5 now"))

    def test_a_container_address_change_is_the_same_flow(self):
        ev = [{"ts": T0, "ts_agent": 1000.0, "type": "connect", "comm": "python3", "daddr": "172.18.0.13", "machine_id": HOST, "event_uuid": "q1"},
              {"ts": T0 + 1, "ts_agent": 1001.0, "type": "connect", "comm": "python3", "daddr": "172.18.0.7:5432", "machine_id": HOST, "event_uuid": "q2"}]
        b = [x for x in F.stream_buckets(iter(ev), HOST, T0, T0 + 3 * F.WINDOW_S, "linux") if x.flows][0]
        self.assertEqual(dict(b.flows), {("python3", "172.18.*"): 2})

    def test_combo_alarms_on_whichever_scorer_finds_it_rare_in_its_own_unit(self):
        st = {"combo": {"flow": F.Surprise().fit([0.0] * 90 + [0.5] * 10), "family": F.Surprise().fit(list(np.linspace(1, 200, 100)))}}
        usual = F.combo_score(st, {"flow": (0.0, None), "family": (20.0, None)})
        flow_only = F.combo_score(st, {"flow": (3.0, None), "family": (20.0, None)})          # 3.0 in flow units is beyond every calibration window
        family_only = F.combo_score(st, {"flow": (0.0, None), "family": (900.0, None)})       # 900 in family units is beyond every calibration window
        self.assertGreater(flow_only, usual + 1.0)
        self.assertGreater(family_only, usual + 1.0)
        self.assertAlmostEqual(flow_only, family_only, places=6)                              # both are 'beyond all 100': the units no longer matter
        self.assertTrue(math.isnan(F.combo_score(st, {"flow": (float("nan"), None), "family": (float("nan"), None)})))
        self.assertTrue(math.isnan(F.combo_score({}, {"flow": (1.0, None), "family": (1.0, None)})))

    def test_combo_end_to_end_keeps_the_flow_scorer_hits_and_no_benign_alarms(self):
        st = F.train(self.tr_ev, self.tr_cap, HOST)
        v = F.evaluate(st, self.ev_ev, self.ev_cap, HOST, [25])["budgets"]["25"]["combo"]
        self.assertEqual(v["by_scenario"], {"sim_auth_bruteforce": "1/1", "sim_beacon": "1/1", "sim_priv_misuse": "1/1"})
        self.assertEqual(v["benign_false_alarms"], 0)

    def test_incidents_merge_flagged_windows_of_one_run(self):
        self.assertEqual(F.incidents([("a", 0.0), ("a", 15.0), ("a", 30.0), ("a", 300.0), ("b", 0.0)]), 3)
        self.assertEqual(F.incidents([]), 0)

    def test_surprise_is_zero_for_usual_and_grows_beyond_everything_seen(self):
        s = F.Surprise().fit([0, 0, 0, 1, 1, 2, 5])
        self.assertEqual(s.score(0), 0.0)
        self.assertLess(s.score(1), 0.3)
        self.assertGreater(s.score(100), s.score(5))
        self.assertAlmostEqual(s.score(100), math.log10(8))


if __name__ == "__main__":
    unittest.main()
