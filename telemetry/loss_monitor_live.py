"""Loss monitor, live runner (Workstream A): turns `telemetry.loss_monitor` into a metrics file that the existing exporter serves.

OFF unless an operator starts it: no compose service, timer or default config runs it. It only READS stored rows (two ClickHouse SELECTs)
and writes one `.prom` file into the exporter's text-file directory (`/etc/ghostit/metrics` on the host, see docker-compose.observability.yml).
It touches no gateway, agent, detector or response path. The gateway is NOT changed: loss is read from the stored `telemetry_loss` rows, the
same rows the agents already send.

Usage:  python3 -m telemetry.loss_monitor_live --textfile-dir /etc/ghostit/metrics [--interval 60] [--silence 300] [--once]
        ClickHouse: GHOST_CH_HOST / GHOST_CH_PORT / GHOST_CH_USER / GHOST_CH_DB / GHOST_CH_PASSWORD (read from the environment, never printed).

Honesty rules (the same as telemetry.loss_monitor): silence is not "no loss"; an unreadable report is counted, not zero. Three more:
  * if the monitor cannot read ClickHouse it writes `ghost_telemetry_monitor_ok 0` and NO endpoint series, so a dead monitor never looks like
    a healthy fleet (an alert fires on ok == 0 and on a file that stops being updated);
  * the exporter reads at most 64 KiB of a file, so the endpoints are cut at `max_endpoints` with the worst first, and the number left out is
    published (`ghost_telemetry_monitor_endpoints_omitted`), never silently dropped;
  * the file is replaced atomically (temp file, then rename)."""
from __future__ import annotations

import os
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import loss_monitor as M

Fetch = Callable[[str], List[Dict[str, Any]]]

LOSS_SQL = ("SELECT machine_id, customer_id, boot_id, type, args, toUnixTimestamp(received_dt) AS received_epoch "
            "FROM ghostit.ghost_events WHERE type = 'telemetry_loss' AND received_dt > now() - INTERVAL 7 DAY")
LAST_SQL = ("SELECT 'last' AS kind, machine_id, any(customer_id) AS customer_id, toUnixTimestamp(max(received_dt)) AS last_epoch "
            "FROM ghostit.ghost_events WHERE received_dt > now() - INTERVAL 7 DAY AND machine_id != '' AND type NOT IN ('detection', 'canary_hit') "
            "GROUP BY machine_id")
FILE_NAME = "ghost_telemetry.prom"
MAX_ENDPOINTS = 60                      # about 750 bytes each: stays under the exporter's 64 KiB read limit
_SEVERITY = {"LOSS_REPORTED": 0, "UNKNOWN": 1, "NO_LOSS_REPORTED_WHILE_ALIVE": 2}


def run_once(fetch: Fetch, now: float, silence_s: float = M.DEFAULT_SILENCE_S, max_endpoints: int = MAX_ENDPOINTS) -> str:
    """Return the text of the metrics file. Never raises: a failure is published as ok = 0."""
    head = ["# TYPE ghost_telemetry_monitor_run_timestamp_seconds gauge", "ghost_telemetry_monitor_run_timestamp_seconds %d" % int(now),
            "# TYPE ghost_telemetry_monitor_ok gauge"]
    try:
        rows = list(fetch(LOSS_SQL)) + list(fetch(LAST_SQL))
        res = M.monitor(rows, now, silence_s)
    except Exception:
        return "\n".join(head + ["ghost_telemetry_monitor_ok 0"]) + "\n"
    eps = res["endpoints"]
    order = sorted(eps, key=lambda m: (_SEVERITY.get(eps[m]["status"], 3), -eps[m]["lost_total"], m))
    kept = order[:max(0, max_endpoints)]
    res = dict(res, endpoints={m: eps[m] for m in kept})
    tail = ["# TYPE ghost_telemetry_monitor_endpoints_omitted gauge", "ghost_telemetry_monitor_endpoints_omitted %d" % (len(order) - len(kept)),
            "# TYPE ghost_telemetry_monitor_rows_skipped gauge", "ghost_telemetry_monitor_rows_skipped %d" % res["rows_skipped"]]
    return "\n".join(head + ["ghost_telemetry_monitor_ok 1"]) + "\n" + M.prometheus(res) + "\n".join(tail) + "\n"


def write_atomic(path: str, text: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, "." + os.path.basename(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def _clickhouse_fetch() -> Fetch:
    import clickhouse_connect            # the password comes from the environment and is never printed
    pw = os.environ.get("GHOST_CH_PASSWORD")
    if not pw:
        raise RuntimeError("set GHOST_CH_PASSWORD")
    cli = clickhouse_connect.get_client(host=os.environ.get("GHOST_CH_HOST", "clickhouse"), port=int(os.environ.get("GHOST_CH_PORT", "8123")),
                                        username=os.environ.get("GHOST_CH_USER", "ghostit"), password=pw,
                                        database=os.environ.get("GHOST_CH_DB", "ghostit"), connect_timeout=10, send_receive_timeout=60)

    def fetch(sql: str) -> List[Dict[str, Any]]:
        r = cli.query(sql)
        return [dict(zip(r.column_names, row)) for row in r.result_rows]
    return fetch


def main(argv: List[str]) -> int:
    def opt(name: str, default: Optional[str]) -> Optional[str]:
        return argv[argv.index(name) + 1] if name in argv else default
    directory = opt("--textfile-dir", None)
    if not directory:
        print(__doc__)
        return 3
    interval, silence = float(opt("--interval", "60")), float(opt("--silence", str(M.DEFAULT_SILENCE_S)))
    path = os.path.join(directory, FILE_NAME)
    fetch: Optional[Fetch] = None
    while True:
        try:
            fetch = fetch or _clickhouse_fetch()
        except Exception:
            fetch = None
        text = run_once(fetch if fetch else (lambda _s: (_ for _ in ()).throw(RuntimeError("no connection"))), time.time(), silence)
        write_atomic(path, text)
        if "--once" in argv:
            return 0 if "ghost_telemetry_monitor_ok 1" in text else 1
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
