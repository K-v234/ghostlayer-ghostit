"""Feature extraction against a fake ClickHouse HTTP endpoint (no real data needed).  python -m unittest fl.test_features"""
import http.server
import os
import sys
import threading
import unittest
import urllib.parse

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fl import features as F   # noqa: E402


def row(win, n, per_type, other, dist, uid0, score):
    return "\t".join(str(x) for x in [win, n, *per_type, other, *dist, uid0, score])


class Fake(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        sql = self.rfile.read(int(self.headers["Content-Length"])).decode()
        Fake.seen.append((sql, urllib.parse.urlparse(self.path).query))
        if "DISTINCT" in sql:
            body = "7\n"
        else:
            body = "\n".join([row(5, 1000, [10] * 15, 2, [3, 4, 5, 6], 0.25, 20.0), row(6, 2000, [0] * 15, 0, [1, 1, 1, 1], 0, 0),
                              row(7, 3000, [1] * 15, 1, [2, 2, 2, 2], 1.0, 100.0)]) + "\n"
        self.send_response(200); self.end_headers(); self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class Features(unittest.TestCase):
    def setUp(self):
        Fake.seen = []
        srv = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.ch = F.ClickHouse("http://127.0.0.1:%d/" % srv.server_port, "u", "p", "d")

    def test_schema_is_fixed_and_vectors_have_the_right_shape(self):
        self.assertEqual(F.DIM, len(F.FEATURES_V1))
        self.assertEqual(F.FEATURES_V1[0], "n_events")
        ids, X, flagged = F.windows(self.ch, "t1")
        self.assertEqual(X.shape, (3, F.DIM))
        self.assertEqual(list(ids), [5, 6, 7])
        self.assertEqual(list(flagged), [False, False, True])
        self.assertAlmostEqual(X[0, 0], np.log1p(1000))
        self.assertAlmostEqual(X[0, -2], 0.25)                      # frac_uid0 untouched
        self.assertAlmostEqual(X[0, -1], 0.2)                       # mean score scaled to 0..1
        self.assertTrue(np.all(np.isfinite(X)))

    def test_queries_use_server_side_parameters_not_string_building(self):
        F.windows(self.ch, "t'; DROP TABLE x;--", window_s=2, min_events=50)
        for sql, qs in Fake.seen:
            self.assertNotIn("DROP", sql)
            self.assertIn("{t:String}", sql)
        qs = Fake.seen[0][1]
        self.assertIn("param_w=2", qs); self.assertIn("param_m=50", qs); self.assertIn("param_t=", qs)

    def test_event_time_mode_uses_ts_and_boot_epoch_and_current_boot_only(self):
        F.windows(self.ch, "t1", boot_epoch=1795403460)
        for sql, qs in Fake.seen:
            self.assertIn("ts / 1000000000", sql)
            self.assertIn("received_at >= {s:UInt64}", sql)
            self.assertIn("param_b=1795403460", qs); self.assertIn("param_s=1795403460", qs)
        Fake.seen = []
        F.windows(self.ch, "t1", boot_epoch=1795403460, since=1795406000)
        for sql, qs in Fake.seen:
            self.assertIn("param_b=1795403460", qs); self.assertIn("param_s=1795406000", qs)   # boot converts ts; since limits the rows
        Fake.seen = []
        F.windows(self.ch, "t1")
        for sql, qs in Fake.seen:
            self.assertNotIn("ts / 1000000000", sql)
            self.assertNotIn("param_b", qs)

    def test_source_errors_are_reported_not_swallowed(self):
        with self.assertRaises(F.SourceError):
            F.windows(F.ClickHouse("http://127.0.0.1:1/", "u", "p", "d", timeout=1), "t")

    def test_malformed_or_non_finite_rows_are_dropped(self):
        good = row(1, 100, [1] * 15, 0, [1, 1, 1, 1], 0, 0)
        orig = F.ClickHouse.tsv
        F.ClickHouse.tsv = lambda s, sql, **p: ([good.split("\t"), ["2", "nan"] + ["1"] * (F.DIM + 3)] if "GROUP BY" in sql else [])
        try:
            ids, X, _ = F.windows(self.ch, "t")
        finally:
            F.ClickHouse.tsv = orig
        self.assertEqual(list(ids), [1])


if __name__ == "__main__":
    unittest.main()
