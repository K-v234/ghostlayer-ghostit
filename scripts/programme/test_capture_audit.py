import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture_audit as C


def _write(rows, raw=()):
    fd, p = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
        for x in raw:
            fh.write(x + "\n")
    return p


class Audit(unittest.TestCase):
    def test_counts_zero_ids_clock_kind_duplicates_and_bad_rows(self):
        p = _write([{"platform": "linux", "type": "exec", "pid": 0, "ppid": 1, "ts": 5, "event_uuid": "a", "args": "SECRET"},
                    {"platform": "linux", "type": "exec", "pid": 7, "ppid": 0, "ts": 2 * 10**18, "event_uuid": "a"},
                    {"platform": "windows", "type": "net_connect", "pid": 3, "event_uuid": "b"}], raw=["not json", "[1]", ""])
        try:
            r = C.audit([p])
        finally:
            os.unlink(p)
        self.assertEqual((r["rows"], r["unparseable"], r["duplicate_event_uuid"]), (5, 2, 1))
        g = {(x["platform"], x["type"]): x for x in r["groups"]}
        lx = g[("linux", "exec")]
        self.assertEqual((lx["n"], lx["zero_valued_id_keys"], lx["ts_looks_monotonic"], lx["ts_looks_wall_ns"]), (2, {"pid": 1, "ppid": 1}, 1, 1))
        self.assertEqual(g[("windows", "net_connect")]["ts_absent"], 1)

    def test_numeric_strings_are_read_as_numbers(self):
        p = _write([{"platform": "linux", "type": "exec", "pid": "0", "ppid": "5", "ts": "2000000000000000000"},
                    {"platform": "linux", "type": "exec", "pid": "x", "ts": "12"}])
        try:
            g = C.audit([p])["groups"][0]
        finally:
            os.unlink(p)
        self.assertEqual((g["zero_valued_id_keys"], g["ts_looks_wall_ns"], g["ts_looks_monotonic"], g["ts_absent"]), ({"pid": 1}, 1, 1, 0))

    def test_output_never_contains_event_text(self):
        p = _write([{"platform": "linux", "type": "open", "file": "/home/x/secret.txt", "args": "password=hunter2", "pid": 1}])
        try:
            out = C.text(C.audit([p])) + json.dumps(C.audit([p]))
        finally:
            os.unlink(p)
        self.assertNotIn("secret", out)
        self.assertNotIn("hunter2", out)

    def test_no_args_prints_usage(self):
        self.assertEqual(C.main([]), 2)


if __name__ == "__main__":
    unittest.main()
