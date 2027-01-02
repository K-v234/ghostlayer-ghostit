import contextlib, io, json, os, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "programme"))
import adapter_audit as AA  # noqa: E402

LIN = {"type": "exec", "pid": "10", "ppid": 1, "uid": 1000, "comm": "bash", "file": "/secret/path/x", "args": "SECRETARG", "ts": 5, "machine_id": "vm",
       "agent": "", "customer_id": "c", "event_uuid": "u", "boot_id": "b", "monotonic_sequence": 1, "proc_start_ns": "7", "parent_start_ns": 0, "coalesced": 3}
WIN = {"type": "file_write", "pid": 4, "ppid": 0, "comm": "a.exe", "file": "C:\\secret", "ts": 9, "machine_id": "win", "agent": "windows-c9", "customer_id": "c",
       "event_uuid": "w", "boot_id": "bw", "monotonic_sequence": 1, "proc_start_ns": 0, "parent_start_ns": 0, "coalesced": 1}


def run(rows, extra=()):
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
        for r in rows:
            fh.write((r if isinstance(r, str) else json.dumps(r)) + "\n")
    try:
        return AA.audit([fh.name] + list(extra)), fh.name
    finally:
        pass


class Audit(unittest.TestCase):
    def test_counts_and_platforms(self):
        r, path = run([LIN, LIN, WIN, {"type": "detection", "pid": 1}, "not json", {"no": "type"}, ""])
        os.unlink(path)
        self.assertEqual(r["rows_read"], 6)
        self.assertEqual(r["skipped"], {"pipeline_row": 1, "unreadable_or_no_type": 2})
        g = r["groups"]
        self.assertEqual((g["linux/exec"]["rows"], g["linux/exec"]["occurrences"], g["linux/exec"]["instance_id_derivable"]), (2, 6, 2))
        self.assertEqual((g["windows/file_write"]["rows"], g["windows/file_write"]["instance_id_derivable"]), (1, 0))
        self.assertEqual(g["windows/file_write"]["field_states"]["process_start_time_ns"], {"unsupported": 1})
        self.assertEqual(g["linux/exec"]["field_states"]["parent_start_time_ns"], {"missing": 2})

    def test_endpoint_and_agent_summary(self):
        r, path = run([LIN, dict(LIN, monotonic_sequence=4), WIN])
        os.unlink(path)
        e = r["endpoints"]["c|vm|"]
        self.assertEqual((e["rows"], e["occurrences"], e["boots"], e["missing_seq_at_least"]), (2, 6, 1, 2))
        self.assertEqual(r["agents_by_machine"]["vm"], {"(empty)": 2})
        self.assertEqual(r["agents_by_machine"]["win"], {"windows-c9": 1})

    def test_no_event_text_in_output(self):
        r, path = run([LIN, WIN])
        os.unlink(path)
        out = json.dumps(r)
        for secret in ("SECRETARG", "/secret/path", "C:\\\\secret", "bash"):
            self.assertNotIn(secret, out)
        f = path_of(LIN, WIN)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = AA.main([f])
        os.unlink(f)
        self.assertEqual(code, 0)
        for secret in ("SECRETARG", "/secret/path"):
            self.assertNotIn(secret, buf.getvalue())
        self.assertIn("process instance id derivable", buf.getvalue())

    def test_usage_without_files(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(AA.main([]), 2)
        self.assertIn("Usage", buf.getvalue())

    def test_json_mode(self):
        f = path_of(LIN)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = AA.main([f, "--json"])
        os.unlink(f)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buf.getvalue())["rows_read"], 1)


def path_of(*rows):
    fh = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
    for r in rows:
        fh.write(json.dumps(r) + "\n")
    fh.close()
    return fh.name


if __name__ == "__main__":
    unittest.main()
