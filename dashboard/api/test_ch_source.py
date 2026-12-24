"""Stdlib-only: python3 dashboard/api/test_ch_source.py  (loads just the ClickHouse-source helpers from server.py)"""
import ast, json, os, threading, time, unittest
import dash_cache
from datetime import datetime, timezone

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server.py")).read()
NAMES = {"_JsonBody", "_dash_cached", "_ch_alert_row", "_alert_noise_filter", "_fetch_alerts", "_top_source", "_stats_source"}


class _HX(Exception):
    def __init__(self, status_code, detail=None):
        super().__init__(detail); self.status_code, self.detail = status_code, detail


def _load(source="clickhouse", **stubs):
    keep = []
    for n in ast.parse(SRC).body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in NAMES:
            keep.append(n)
    class Log:
        def warning(self, *a): self.last = a
    ns = {"json": json, "time": time, "datetime": datetime, "timezone": timezone, "log": Log(), "DASH_SOURCE": source,
          "_DASH_CACHE": {}, "_DASH_LOCK": threading.Lock(), "dash_cache": dash_cache, "PIPELINE_API": "http://p",
          "NOISE_COMMS": {"ghost-agent", ""}, "NOISE_REASONS": {"file_close_write"}}
    ns.update(stubs)
    exec(compile(ast.Module(keep, []), "dash", "exec"), ns)
    return ns


class Rows(unittest.TestCase):
    def test_untagged_rows_normalise_to_none_so_scoping_fails_closed(self):
        r = _load()["_ch_alert_row"]({"id": 7, "comm": "x", "alert": 1, "customer_id": "", "machine_id": "", "reasons": "", "dport": 0})
        self.assertIsNone(r["customer_id"]); self.assertIsNone(r["machine_id"])
        self.assertEqual(r["reasons"], []); self.assertIs(r["alert"], True); self.assertIsNone(r["dport"])

    def test_json_reasons_become_a_list_and_tags_survive(self):
        r = _load()["_ch_alert_row"]({"reasons": '["a","b"]', "customer_id": "t1", "machine_id": "vm", "host": ""})
        self.assertEqual(r["reasons"], ["a", "b"]); self.assertEqual(r["customer_id"], "t1"); self.assertEqual(r["host"], "linux")

    def test_noise_filter_matches_the_old_rules(self):
        f = _load()["_alert_noise_filter"]; now = int(time.time())
        rows = [{"comm": "ghost-agent", "received_at": now}, {"comm": "ok", "received_at": now},
                {"comm": "ok", "received_at": now - 90000}, {"comm": "ok", "received_at": now, "reasons": ["file_close_write"]},
                {"comm": "ok", "received_at": now, "file": "python3 made outbound TCP connection to 127.0.0.1"}]
        self.assertEqual(len(f(rows)), 1)


class Sources(unittest.TestCase):
    def test_alerts_come_from_clickhouse_and_are_cached(self):
        calls = []
        ns = _load(_ch_alerts=lambda n, t=None, c=None: calls.append(n) or [{"comm": "ok", "received_at": int(time.time())}],
                   _fetch_alerts_pipeline=lambda n: self.fail("pipeline must not be used"))
        self.assertEqual(len(ns["_fetch_alerts"](50)), 1); ns["_fetch_alerts"](50)
        self.assertEqual(len(calls), 1)

    def test_clickhouse_failure_returns_503_not_the_retired_pipeline(self):
        def boom(n, t=None, c=None): raise RuntimeError("down")
        ns = _load(_ch_alerts=boom, HTTPException=_HX, _fetch_alerts_pipeline=lambda n: self.fail("the retired pipeline must not be used"))
        with self.assertRaises(_HX) as cm:
            ns["_fetch_alerts"](5)
        self.assertEqual(cm.exception.status_code, 503)

    def test_tenant_is_part_of_the_cache_key_and_reaches_the_query(self):
        calls = []
        ns = _load(_ch_alerts=lambda n, t=None, c=None: calls.append((n, t)) or [{"comm": "ok", "received_at": int(time.time())}],
                   _fetch_alerts_pipeline=lambda n: self.fail("pipeline must not be used"))
        ns["_fetch_alerts"](50, "a"); ns["_fetch_alerts"](50, "b"); ns["_fetch_alerts"](50, "a")
        self.assertEqual(calls, [(50, "a"), (50, "b")])

    def test_cursor_is_part_of_the_cache_key_and_reaches_the_query(self):
        calls = []
        ns = _load(_ch_alerts=lambda n, t=None, c=None: calls.append(c) or [{"comm": "ok", "received_at": int(time.time())}],
                   _fetch_alerts_pipeline=lambda n: self.fail("pipeline must not be used"))
        ns["_fetch_alerts"](50, "a", None); ns["_fetch_alerts"](50, "a", "100.7"); ns["_fetch_alerts"](50, "a", "100.7")
        self.assertEqual(calls, [None, "100.7"])

    def test_one_retry_hides_a_single_clickhouse_stall(self):
        n = [0]
        def flaky(lim, t=None, c=None):
            n[0] += 1
            if n[0] == 1: raise RuntimeError("stall")
            return [{"comm": "ok", "received_at": int(time.time())}]
        ns = _load(_ch_alerts=flaky, HTTPException=_HX, _fetch_alerts_pipeline=lambda x: self.fail("no pipeline"))
        self.assertEqual(len(ns["_fetch_alerts"](5)), 1); self.assertEqual(n[0], 2)

    def test_switch_restores_the_pipeline_path(self):
        ns = _load(source="pipeline", _ch_alerts=lambda n: self.fail("clickhouse must not be used"), _fetch_alerts_pipeline=lambda n: ["pipeline"])
        self.assertEqual(ns["_fetch_alerts"](5), ["pipeline"])

    def test_process_list_keeps_the_pipeline_json_shape(self):
        ns = _load(_ch_rows=lambda sql: [{"comm": "bash", "pid": 4, "total": 9, "alerts": 1, "max_score": 50, "last_seen": 5, "host": "", "event_types": 3}])
        with ns["_top_source"](50) as r:
            p = json.loads(r.read())["processes"][0]
        self.assertEqual((p["comm"], p["pid"], p["total"], p["alerts"], p["host"]), ("bash", 4, 9, 1, "linux"))

    def test_stats_keep_their_keys_and_return_503_on_error(self):
        def rows(sql):
            return [{"n": 100, "a": 2, "up": 5, "uc": 6}] if "countIf" in sql else [{"t": 118000000}]
        ns = _load(_ch_rows=rows)
        with ns["_stats_source"]() as r:
            d = json.loads(r.read())
        self.assertEqual((d["total"], d["alerts"], d["unique_pids"], d["unique_procs"], d["hot_buffer"]), (118000000, 2, 5, 6, 100))
        def boom(sql): raise RuntimeError("x")
        ns2 = _load(_ch_rows=boom, HTTPException=_HX, _pipeline_urlopen=lambda u, timeout=5: self.fail("the pipeline must not be called"))
        with self.assertRaises(_HX) as cm:
            ns2["_stats_source"]()
        self.assertEqual(cm.exception.status_code, 503)

    def test_process_list_returns_503_when_clickhouse_fails(self):
        def boom(sql): raise RuntimeError("x")
        ns = _load(_ch_rows=boom, HTTPException=_HX, _pipeline_urlopen=lambda u, timeout=5: self.fail("the pipeline must not be called"))
        with self.assertRaises(_HX) as cm:
            ns["_top_source"](50)
        self.assertEqual(cm.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
