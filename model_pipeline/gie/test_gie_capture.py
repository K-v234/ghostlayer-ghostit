import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import capture as C, dataset as D

T0 = 1790000000.0
H = "lab-linux-1"

def ev(t, typ="exec", uuid=None, host=H, **kw):
    e = {"ts": int((T0 + t) * 1e9), "type": typ, "machine_id": host, "comm": kw.pop("comm", "bash"), "pid": 5, "ppid": 1}
    if uuid: e["event_uuid"] = uuid
    e.update(kw); return e

def cap(*entries):
    return [dict(host=H, platform="linux", operator="keerthi", **e) for e in entries]

def write(path, rows):
    with open(path, "w") as fh:
        for r in rows: fh.write(json.dumps(r) + "\n")

BASE = [dict(kind="baseline_start", t=T0), dict(kind="baseline_end", t=T0 + 120),
        dict(kind="run_start", t=T0 + 200, scenario_id="sim_bulk_file_modify", run_id="r1"), dict(kind="run_end", t=T0 + 260, run_id="r1", scenario_id="sim_bulk_file_modify"),
        dict(kind="run_start", t=T0 + 400, scenario_id="benign_dev_build", run_id="r2"), dict(kind="run_end", t=T0 + 460, run_id="r2", scenario_id="benign_dev_build")]

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.ep = os.path.join(self.d, "e.jsonl"); self.cp = os.path.join(self.d, "c.jsonl")

    def events(self, extra=()):
        out = []
        for t in range(0, 480, 5):          # an event every 5 s, except a silent gap 420..440 inside the benign run
            if 420 <= t < 440: continue
            out.append(ev(t, uuid="u%d" % t, comm="bash"))
            if 200 <= t < 260: out.append(ev(t, "open", uuid="w%d" % t, flags=1, file="/data/f%d.locked" % t))
        out += list(extra)
        out.sort(key=lambda e: e['ts'])
        write(self.ep, out)

    def test_labels_edges_gaps(self):
        write(self.cp, cap(*BASE)); self.events()
        rows, st = C.build_rows(self.ep, self.cp)
        lab = {}
        for r in rows: lab.setdefault(r.scenario_id, []).append(r.label)
        self.assertTrue(all(x == "benign" for x in lab["baseline@%s@%d" % (H, int(T0))] if x != "uncertain"))
        self.assertIn("malicious", lab["r1"]); self.assertIn("uncertain", lab["r1"])       # edge windows are not trusted
        self.assertEqual({x for x in lab["r1"]} - {"malicious", "uncertain"}, set())
        self.assertGreater(st["dropped"]["outside_declared"], 0)                          # time between periods is not labelled
        self.assertGreater(st["dropped"]["no_events_from_host"], 0)                       # silence is not benign
        for r in rows:
            self.assertEqual(r.prov["kind"], "ground_truth_scenario"); self.assertEqual(r.record.sample_kind, "observed")
            self.assertEqual(r.trusted, r.label in ("benign", "malicious"))

    def test_malicious_windows_see_the_writes(self):
        write(self.cp, cap(*BASE)); self.events()
        rows, _ = C.build_rows(self.ep, self.cp)
        i = C.L.V2.NAMES.index("file_write_rate")
        mal = [r.record.values[i] for r in rows if r.label == "malicious"]; ben = [r.record.values[i] for r in rows if r.label == "benign"]
        self.assertGreater(min(mal), max(ben))

    def test_duplicates_and_degraded(self):
        write(self.cp, cap(*BASE))
        self.events([ev(10, uuid="u10"), ev(15, "telemetry_loss", uuid="loss1")])
        rows, st = C.build_rows(self.ep, self.cp)
        self.assertEqual(st["duplicates"], 1)
        self.assertTrue(any(k.startswith("degraded_window") for k in st["dropped"]))

    def test_bad_capture_logs_refused(self):
        for bad in ([dict(kind="run_start", t=T0, scenario_id="nope", run_id="x")],
                    [dict(kind="run_start", t=T0, scenario_id="benign_dev_build", run_id="x")],                                  # never closed
                    [dict(kind="run_end", t=T0 + 5, run_id="x", scenario_id="benign_dev_build")],                                # never started
                    [dict(kind="run_start", t=T0 + 9, scenario_id="benign_dev_build", run_id="x"), dict(kind="run_end", t=T0 + 1, run_id="x", scenario_id="benign_dev_build")]):
            write(self.cp, cap(*bad)); self.events()
            with self.assertRaises(C.CaptureError): C.build_rows(self.ep, self.cp)

    def test_dataset_is_verifiable_and_claims_are_real(self):
        write(self.cp, cap(*BASE)); self.events()
        out = os.path.join(self.d, "ds"); m, st = C.build_dataset(out, self.ep, self.cp, "lab-test")
        self.assertTrue(m["claims_allowed"]); self.assertEqual(m["source_kind"], "observed_lab"); self.assertGreater(m["trusted_sample_count"], 0)
        D.verify_dataset(out)

    def test_other_hosts_events_are_ignored(self):
        write(self.cp, cap(*BASE)); self.events([ev(210, "open", uuid="x1", host="someone-else", flags=1, file="/x")])
        rows, st = C.build_rows(self.ep, self.cp)
        self.assertEqual(st["hosts_without_periods"], 1); self.assertTrue(all(r.host_id == H for r in rows))

    def test_quoted_integer_timestamps(self):
        write(self.cp, cap(*BASE)); self.events()
        evs = [json.loads(l) for l in open(self.ep)]
        for e in evs: e["ts"] = str(e["ts"]); e["pid"] = str(e["pid"])
        write(self.ep, evs)
        rows, st = C.build_rows(self.ep, self.cp)
        self.assertGreater(len(rows), 0); self.assertNotIn("event_without_time", st["dropped"])

    def test_exclude_drops_scenario_and_rejects_unknown(self):
        write(self.cp, cap(*BASE)); self.events()
        rows, st = C.build_rows(self.ep, self.cp, exclude=("sim_bulk_file_modify",))
        self.assertNotIn("r1", {r.scenario_id for r in rows}); self.assertNotIn("malicious", {r.label for r in rows})
        with self.assertRaises(C.CaptureError): C.build_rows(self.ep, self.cp, exclude=("nope",))

    def test_boot_relative_ts_uses_wall_and_never_a_fake_time(self):
        write(self.cp, cap(*BASE)); self.events()
        evs = [json.loads(l) for l in open(self.ep)]
        for e in evs:
            e["wall"] = int(e["ts"] / 1e9); e["ts"] = 11105089687003 + len(str(e["event_uuid"]))   # Linux style: nanoseconds since boot
        evs.sort(key=lambda e: e["wall"]); write(self.ep, evs)
        rows, st = C.build_rows(self.ep, self.cp)
        self.assertGreater(len(rows), 0); self.assertIn("malicious", {r.label for r in rows}); self.assertNotIn("event_time_not_a_wall_clock", st["dropped"])
        for e in evs: e.pop("wall")                                                  # without `wall` the boot-relative ts is refused, not guessed
        write(self.ep, evs)
        rows, st = C.build_rows(self.ep, self.cp)
        self.assertEqual(rows, []); self.assertGreater(st["dropped"]["event_time_not_a_wall_clock"], 0)
        with self.assertRaises(C.CaptureError): C.build_dataset(os.path.join(self.d, "x"), self.ep, self.cp, "t")

    def test_v3_net_gap_cv_regular_vs_irregular_connections(self):
        ev_ = []
        for k in range(200, 260):                      # a timer: one connection every second
            ev_.append(ev(k - 0.0, "connect"))
        gaps = [0.1, 0.1, 2.5, 0.2, 3.0, 0.1, 1.9, 0.3, 0.1, 2.2]
        t = 400.0
        while t < 460:                                 # a person: bursts and pauses
            ev_.append(ev(t, "connect")); t += gaps[int(t * 10) % len(gaps)]
        ev_.append(ev(0.0)); ev_.append(ev(470.0))
        ev_.sort(key=lambda e: e["ts"])
        write(self.ep, ev_); write(self.cp, cap(*BASE))
        rows, _ = C.build_rows(self.ep, self.cp, schema="v3")
        self.assertEqual(rows[0].record.feature_schema_id, "ghost.behaviour.v3")
        i = D.FR.NAMES_V3.index("net_gap_cv")
        def cvs(run):
            return [r.record.values[i] for r in rows if r.scenario_id == run and r.record.observed[i]]
        reg, irr = cvs("r1"), cvs("r2")
        self.assertTrue(reg and irr)
        self.assertLess(max(reg), 0.05)                 # perfectly regular timer
        self.assertGreater(min(irr), 0.5)               # bursty
        rows2, _ = C.build_rows(self.ep, self.cp)       # default stays v2, no new column
        self.assertEqual(rows2[0].record.feature_schema_id, "ghost.behaviour.v2")
        self.assertEqual(len(rows2[0].record.values), 16)

    def test_runner_tree_scope_ignores_background_and_needs_a_root(self):
        cp = cap(*[dict(e, pid=100) for e in BASE])
        write(self.cp, cp)
        evs = []
        for t in range(0, 480, 5):
            for k in range(50):                                                      # heavy background: a different process tree
                evs.append(ev(t, "open", uuid="bg%d_%d" % (t, k), pid=500, ppid=1, flags=1, file="/var/lib/db/f%d" % k))
            evs.append(ev(t, uuid="x%d" % t, pid=101, ppid=100, comm="bash"))        # child of the runner
            if 200 <= t < 260:
                for k in range(4):
                    evs.append(ev(t, "open", uuid="w%d_%d" % (t, k), pid=102, ppid=101, flags=1, file="/data/f%d.locked" % k))
        evs.sort(key=lambda e: e["ts"]); write(self.ep, evs)
        i = C.L.V2.NAMES.index("file_write_rate")
        host_rows, _ = C.build_rows(self.ep, self.cp)
        tree_rows, st = C.build_rows(self.ep, self.cp, scope="runner_tree")
        self.assertGreater(st["out_of_scope_events"], 0)
        mal = [r.record.values[i] for r in tree_rows if r.label == "malicious"]; ben = [r.record.values[i] for r in tree_rows if r.label == "benign"]
        self.assertGreater(min(mal), max(ben))                                       # visible when only the runner's tree is counted
        hm = [r.record.values[i] for r in host_rows if r.label == "malicious"]; hb = [r.record.values[i] for r in host_rows if r.label == "benign"]
        self.assertLess(min(hm) / max(hb), 1.5)                                      # host-wide the attack is a small bump on the background; in-tree it is the whole signal
        self.assertEqual(max(ben), 0.0)
        write(self.cp, cap(*BASE))                                                   # no pid anywhere and no runner command line: refuse, do not guess
        with self.assertRaises(C.CaptureError): C.build_rows(self.ep, self.cp, scope="runner_tree")

if __name__ == "__main__": unittest.main()
