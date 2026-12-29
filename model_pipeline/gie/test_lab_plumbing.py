"""Lab plumbing: log receiver, event-time export and its check, capture check, evaluation runner (independence ledger). All synthetic; nothing touches a database or a PC."""
import http.client
import importlib.util
import io
import json
import os
import contextlib
import tempfile
import threading
import unittest
from unittest import mock

from model_pipeline.gie import capture_check as CC
from model_pipeline.gie import win_eval as WE
from model_pipeline.gie import win_export as WX

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
spec = importlib.util.spec_from_file_location("receive_logs", os.path.join(ROOT, "scripts", "lab", "receive_logs.py"))
RL = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RL)

HOST = "win-test-01"


def write_lines(path, rows):
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def marks(t0, scen):
    out = []
    for i, s in enumerate(scen):
        a = t0 + i * 100
        out.append({"kind": "run_start", "host": HOST, "scenario_id": s, "run_id": "%s#r1" % s, "t": a, "pid": 1})
        out.append({"kind": "run_end", "host": HOST, "scenario_id": s, "run_id": "%s#r1" % s, "t": a + 40})
    return out


def ev(t, typ, comm="x.exe", daddr=None):
    return {"machine_id": HOST, "wall": int(t), "ts": int(t) * 10**9, "type": typ, "comm": comm, "daddr": daddr, "event_uuid": "u%d%s%s" % (t, typ, comm)}


class Range(unittest.TestCase):
    def test_range_pads_and_ignores_other_lines(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "c.jsonl")
        write_lines(p, [{"kind": "run_start", "t": 1000.5}, {"kind": "run_end", "t": 1500.2}, {"kind": "note", "t": 5}, {"kind": "run_end", "t": "x"}])
        self.assertEqual(WX.capture_range([p]), (940, 1560))

    def test_no_marks_is_refused(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "c.jsonl")
        write_lines(p, [{"kind": "note", "t": 5}])
        with self.assertRaises(ValueError):
            WX.capture_range([p])

    def test_query_uses_event_time_and_refuses_odd_host_names(self):
        q = WX.query(HOST, 100, 200)
        self.assertIn("intDiv(ts,1000000000) BETWEEN 100 AND 200", q)
        self.assertIn("machine_id='win-test-01'", q)
        self.assertNotIn("received_dt", q)
        for bad in ("x' OR 1=1 --", "a b", "", "a;b"):
            with self.assertRaises(ValueError):
                WX.query(bad, 1, 2)
        with self.assertRaises(ValueError):
            WX.query(HOST, 5, 5)


class ExportCheck(unittest.TestCase):
    def export(self, walls):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "e.jsonl")
        write_lines(p, [{"wall": w} for w in walls])
        return p

    def test_even_export_is_ok(self):
        start, end = 0, 4 * 1800
        p = self.export([i * 30 for i in range(4 * 60)])
        r = WX.check_export(p, start, end)
        self.assertEqual(r["problems"], [])
        self.assertEqual(r["events"], 240)

    def test_a_delivery_gap_is_flagged(self):
        start, end = 0, 6 * 1800
        walls = [i * 20 for i in range(2 * 90)] + [4 * 1800 + i * 20 for i in range(2 * 90)]   # bins 2 and 3 are empty
        r = WX.check_export(self.export(walls), start, end)
        self.assertEqual(r["quiet_bins"], [2 * 1800, 3 * 1800])
        self.assertTrue(any("half-hours" in x for x in r["problems"]))

    def test_empty_and_outside_are_flagged(self):
        self.assertTrue(WX.check_export(self.export([]), 0, 100)["problems"])
        r = WX.check_export(self.export([5, 50, 5000]), 0, 100)
        self.assertEqual(r["outside"], 1)

    def test_main_dry_run_and_export_with_a_fake_docker(self):
        d = tempfile.mkdtemp()
        cap = os.path.join(d, "c.jsonl")
        write_lines(cap, [{"kind": "run_start", "t": 1000}, {"kind": "run_end", "t": 1100}])
        out = os.path.join(d, "e.jsonl")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(WX.main(["--host", HOST, "--capture", cap, "--out", out, "--dry-run"]), 0)
        self.assertIn("SELECT", buf.getvalue())
        self.assertFalse(os.path.exists(out))

        def fake(cmd, stdout=None):
            self.assertEqual(cmd[:4], ["docker", "exec", WX.CONTAINER, "clickhouse-client"])      # an argument list, never a shell string
            for w in range(940, 1160, 10):
                stdout.write((json.dumps({"wall": w}) + "\n").encode())
            return mock.Mock(returncode=0)
        with mock.patch.object(WX.subprocess, "run", side_effect=fake), contextlib.redirect_stdout(io.StringIO()) as o:
            self.assertEqual(WX.main(["--host", HOST, "--capture", cap, "--out", out]), 0)
        self.assertIn("events 22", o.getvalue())


class Receiver(unittest.TestCase):
    def serve(self, **kw):
        d = tempfile.mkdtemp()
        srv, got = RL.make_server(d, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return d, got, srv.server_address[1]

    def put(self, port, path, body=b"x", length=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.putrequest("PUT", path)
        c.putheader("Content-Length", str(len(body) if length is None else length))
        c.endheaders()
        if length is None:
            c.send(body)
        return c.getresponse().status

    def test_stores_only_named_files_and_only_in_its_folder(self):
        d, got, port = self.serve()
        self.assertEqual(self.put(port, "/capture.jsonl", b"abc"), 200)
        self.assertEqual(self.put(port, "/a/b/../resources.jsonl", b"r"), 200)
        self.assertEqual(self.put(port, "/evil.sh", b"x"), 403)
        self.assertEqual(self.put(port, "/../../etc/passwd", b"x"), 403)
        self.assertEqual(sorted(os.listdir(d)), ["capture.jsonl", "resources.jsonl"])
        with open(os.path.join(d, "capture.jsonl"), "rb") as f:
            self.assertEqual(f.read(), b"abc")
        self.assertEqual(got, {"capture.jsonl", "resources.jsonl"})

    def test_oversized_upload_is_refused_without_reading_it(self):
        d, got, port = self.serve()
        self.assertEqual(self.put(port, "/capture.jsonl", b"", length=RL.MAX_BYTES + 1), 413)
        self.assertEqual(os.listdir(d), [])

    def test_main_exits_when_the_needed_files_arrived(self):
        d = tempfile.mkdtemp()
        res = {}
        # port 0 cannot be learned by the test; use a fixed free port instead
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        t = threading.Thread(target=lambda: res.setdefault("rc", RL.main(["--dest", d, "--port", str(port), "--timeout", "10"])))
        with contextlib.redirect_stdout(io.StringIO()):
            t.start()
            for _ in range(50):
                try:
                    self.put(port, "/capture.jsonl", b"1")
                    break
                except OSError:
                    threading.Event().wait(0.1)
            self.put(port, "/resources.jsonl", b"2")
            t.join(15)
        self.assertEqual(res.get("rc"), 0)


class CaptureCheck(unittest.TestCase):
    def build(self):
        d = tempfile.mkdtemp()
        cap, evs = os.path.join(d, "c.jsonl"), os.path.join(d, "e.jsonl")
        write_lines(cap, marks(1_800_000_000, ["benign_archive_tar", "sim_beacon_cmd", "benign_web_curl"]))
        events = [ev(1_800_000_005, "file_write", "tar.exe"), ev(1_800_000_006, "file_rename", "tar.exe"),
                  ev(1_800_000_110, "net_connect", "curl.exe", "192.168.154.1"), ev(1_800_000_112, "net_connect", "curl.exe", "192.168.154.1")]   # the 3rd run has nothing
        write_lines(evs, events)
        return evs, cap

    def test_rows_flag_a_silent_scenario(self):
        evs, cap = self.build()
        rs = {r["scenario"]: r for r in CC.rows(evs, cap, HOST)}
        self.assertEqual(rs["benign_archive_tar"]["events"], 2)
        self.assertTrue(rs["benign_web_curl"]["silent"])
        self.assertFalse(rs["sim_beacon_cmd"]["silent"])

    def test_net_rows_name_program_and_destination(self):
        evs, cap = self.build()
        r = [x for x in CC.net_rows(evs, cap, HOST) if x["scenario"] == "sim_beacon_cmd"][0]
        self.assertEqual(r["net_connect"], 2)
        self.assertEqual(r["programs"], [("curl.exe", 2)])
        self.assertEqual(r["destinations"], [("192.168.154.1", 2)])


class EvalRunner(unittest.TestCase):
    def folders(self):
        d = tempfile.mkdtemp()
        base, run = os.path.join(d, "base"), os.path.join(d, "run")
        for x in (base, run):
            os.makedirs(x)
            for n in ("events.jsonl", "capture.jsonl"):
                open(os.path.join(x, n), "w").write("")
        dev = os.path.join(d, "dev.json")
        open(dev, "w").write("{}")
        return base, run, dev

    def test_missing_files_are_refused(self):
        base, run, dev = self.folders()
        os.remove(os.path.join(run, "capture.jsonl"))
        with self.assertRaises(SystemExit) as c:
            WE.main(["dev", "--base", base, "--run", run])
        self.assertIn("missing", str(c.exception))

    def test_test_needs_the_dev_result(self):
        base, run, dev = self.folders()
        with self.assertRaises(SystemExit):
            WE.main(["test", "--base", base, "--run", run])

    def test_second_test_run_with_the_same_code_is_refused_unless_a_reason_is_logged(self):
        base, run, dev = self.folders()
        with mock.patch.object(WE.F, "main", return_value=0) as m:
            self.assertEqual(WE.main(["test", "--base", base, "--run", run, "--dev-json", dev]), 0)
            argv = m.call_args[0][0]
            self.assertEqual(argv[argv.index("--splits") + 1], "test")
            self.assertIn("--compare", argv)
            self.assertIn("blocks", argv)
            with self.assertRaises(SystemExit) as c:
                WE.main(["test", "--base", base, "--run", run, "--dev-json", dev])
            self.assertIn("one run per frozen version", str(c.exception))
            self.assertEqual(WE.main(["test", "--base", base, "--run", run, "--dev-json", dev, "--allow-rerun-reason", "first run crashed after printing"]), 0)
        rows = WE.previous_test_runs(os.path.join(run, "test_runs.jsonl"))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["reason"], "first run crashed after printing")

    def test_failed_test_run_is_not_recorded(self):
        base, run, dev = self.folders()
        with mock.patch.object(WE.F, "main", return_value=1):
            WE.main(["test", "--base", base, "--run", run, "--dev-json", dev])
        self.assertEqual(WE.previous_test_runs(os.path.join(run, "test_runs.jsonl")), [])

    def test_dev_mode_uses_dev_split_and_writes_dev_json(self):
        base, run, dev = self.folders()
        with mock.patch.object(WE.F, "main", return_value=0) as m:
            WE.main(["dev", "--base", base, "--run", run])
        argv = m.call_args[0][0]
        self.assertEqual(argv[argv.index("--splits") + 1], "dev")
        self.assertTrue(argv[argv.index("--json") + 1].endswith("dev.json"))
        self.assertNotIn("--compare", argv)

    def test_scorer_hash_changes_with_scorer_code(self):
        d = tempfile.mkdtemp()
        for f in WE.SCORER_FILES:
            os.makedirs(os.path.dirname(os.path.join(d, f)), exist_ok=True)
            open(os.path.join(d, f), "w").write("a")
        h1 = WE.scorer_hash(d)
        open(os.path.join(d, WE.SCORER_FILES[0]), "w").write("b")
        self.assertNotEqual(h1, WE.scorer_hash(d))


if __name__ == "__main__":
    unittest.main()
