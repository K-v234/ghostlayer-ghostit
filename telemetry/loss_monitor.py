"""Loss monitor (Workstream A, loss accounting made visible): reads STORED rows and says, per endpoint, whether loss was reported.

Usage:  python3 -m telemetry.loss_monitor --print-query            (the read-only ClickHouse query to run)
        python3 -m telemetry.loss_monitor ROWS.jsonl [--silence SECONDS] [--prom FILE] [--json]

Not part of the live pipeline: it imports nothing live, runs when an operator or a scheduler starts it, and only reads a file of rows
(`clickhouse-client ... FORMAT JSONEachRow`). It changes no detector, gateway or agent, so nothing here is a response action.

Input rows (one JSON object per line):
  loss rows    {"machine_id", "type": "telemetry_loss", "args" or "cmdline": "<text>", optional "boot_id", "customer_id", "received_epoch"}
  last-seen    {"kind": "last", "machine_id", "last_epoch": <seconds of the newest stored event>, optional "customer_id"}
Rules (the same as telemetry.loss): a report exists only when something was lost, so silence proves nothing. Status per endpoint:
  LOSS_REPORTED                  at least one report with a non-zero LOST counter (pressure counters are shown, never counted as loss)
  UNKNOWN                        no loss reported and no recent event, or no last-seen row: silence is not "clean"
  NO_LOSS_REPORTED_WHILE_ALIVE   no loss reported and events are still arriving. NOT "no loss".
Loss rows whose counters cannot be read are COUNTED (`unreadable`), never dropped and never treated as zero."""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import loss as L

DEFAULT_SILENCE_S = 300.0
QUERY = """-- run read-only, e.g.  clickhouse-client --query "$(python3 -m telemetry.loss_monitor --print-query)" > rows.jsonl
SELECT machine_id, customer_id, boot_id, type, args, toUnixTimestamp(received_dt) AS received_epoch
FROM ghostit.ghost_events WHERE type = 'telemetry_loss' AND received_dt > now() - INTERVAL 7 DAY
FORMAT JSONEachRow;
-- second query (same file, appended):
SELECT 'last' AS kind, machine_id, any(customer_id) AS customer_id, toUnixTimestamp(max(received_dt)) AS last_epoch
FROM ghostit.ghost_events WHERE received_dt > now() - INTERVAL 7 DAY AND machine_id != '' AND type != 'detection'
GROUP BY machine_id FORMAT JSONEachRow;"""


def _platform(row: Dict[str, Any]) -> Optional[str]:
    text = " ".join(str(row.get(k, "")) for k in ("args", "cmdline"))
    keys = " ".join(str(k) for k in row)
    blob = text + " " + keys
    lin = any(n in blob for n in L.LOST["linux"])
    win = any(n in blob for n in L.LOST["windows"])
    return "linux" if lin and not win else "windows" if win and not lin else None


def _report(row: Dict[str, Any]) -> Optional[Tuple[str, L.LossReport]]:
    p = _platform(row)
    if p is None:
        return None
    native = dict(row)
    native["type"] = "telemetry_loss"
    if "cmdline" not in native and isinstance(native.get("args"), str):
        native["cmdline"] = native["args"]           # the stored table keeps the counters as text in `args`
    r = L.parse(native, p)
    return (p, r) if r is not None else None


def monitor(rows: Iterable[Dict[str, Any]], now_epoch: float, silence_s: float = DEFAULT_SILENCE_S) -> Dict[str, Any]:
    if silence_s <= 0:
        raise ValueError("silence limit must be positive")
    ledgers: Dict[Tuple[str, str], L.Ledger] = {}
    last: Dict[str, float] = {}
    plat: Dict[str, str] = {}
    cust: Dict[str, str] = {}
    unreadable: Dict[str, int] = {}
    skipped = 0
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("machine_id"), str) or not row["machine_id"]:
            skipped += 1
            continue
        m = row["machine_id"]
        if row.get("customer_id"):
            cust[m] = str(row["customer_id"])
        if row.get("kind") == "last":
            v = row.get("last_epoch")
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
                last[m] = max(last.get(m, 0.0), float(v))
            else:
                skipped += 1
            continue
        if row.get("type") != "telemetry_loss":
            skipped += 1
            continue
        rep = _report(row)
        if rep is None:
            unreadable[m] = unreadable.get(m, 0) + 1
            continue
        p, r = rep
        plat[m] = p
        ledgers.setdefault((m, str(row.get("boot_id") or "")), L.Ledger(p)).add(r)
    out: Dict[str, Any] = {}
    for m in sorted(set(last) | {k[0] for k in ledgers} | set(unreadable)):
        lost: Dict[str, int] = {}
        pressure: Dict[str, int] = {}
        reports = 0
        bad_totals: List[str] = []
        for (mm, _boot), led in ledgers.items():
            if mm != m:
                continue
            reports += led.reports
            for k, v in led.lost.items():
                lost[k] = lost.get(k, 0) + v
            for k, v in led.pressure.items():
                pressure[k] = pressure.get(k, 0) + v
            bad_totals += led.inconsistent_totals
        age = (now_epoch - last[m]) if m in last else None
        agg = L.Ledger(plat.get(m, "linux"))
        agg.lost = lost
        status = agg.status(age, silence_s)
        out[m] = {"customer_id": cust.get(m, ""), "platform": plat.get(m), "status": status, "reports": reports,
                  "lost_total": sum(lost.values()), "lost": dict(sorted(lost.items())), "pressure": dict(sorted(pressure.items())),
                  "unreadable_reports": unreadable.get(m, 0), "inconsistent_totals": sorted(set(bad_totals)),
                  "seconds_since_last_event": None if age is None else round(age, 1)}
    return {"endpoints": out, "rows_skipped": skipped, "silence_limit_s": silence_s}


def alerts(result: Dict[str, Any]) -> List[str]:
    lines = []
    for m, e in result["endpoints"].items():
        if e["status"] == "LOSS_REPORTED":
            lines.append("LOSS_REPORTED %s: %d events reported lost %s; telemetry from this endpoint is incomplete" % (m, e["lost_total"], e["lost"]))
        elif e["status"] == "UNKNOWN":
            lines.append("UNKNOWN %s: no recent events and no loss report; silence is not proof of no loss" % m)
        if e["unreadable_reports"]:
            lines.append("UNREADABLE %s: %d loss reports could not be read (counted, not treated as zero)" % (m, e["unreadable_reports"]))
    return lines


def prometheus(result: Dict[str, Any]) -> str:
    def q(s: str) -> str:
        return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    out = ["# TYPE ghost_telemetry_reported_lost gauge", "# TYPE ghost_telemetry_status gauge"]
    for m, e in result["endpoints"].items():
        lab = 'machine_id="%s",platform="%s"' % (q(m), q(e["platform"] or "unknown"))
        out.append("ghost_telemetry_reported_lost{%s} %d" % (lab, e["lost_total"]))
        out.append("ghost_telemetry_unreadable_reports{%s} %d" % (lab, e["unreadable_reports"]))
        for s in ("LOSS_REPORTED", "UNKNOWN", "NO_LOSS_REPORTED_WHILE_ALIVE"):
            out.append('ghost_telemetry_status{%s,status="%s"} %d' % (lab, s, 1 if e["status"] == s else 0))
    return "\n".join(out) + "\n"


def exit_code(result: Dict[str, Any]) -> int:
    st = {e["status"] for e in result["endpoints"].values()}
    return 1 if "LOSS_REPORTED" in st else 2 if ("UNKNOWN" in st or any(e["unreadable_reports"] for e in result["endpoints"].values())) else 0


def _read(path: str) -> List[Dict[str, Any]]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            ln = ln.strip()
            if ln:
                try:
                    rows.append(json.loads(ln))
                except ValueError:
                    rows.append({})           # counted as skipped
    return rows


def main(argv: List[str]) -> int:
    import time
    if "--print-query" in argv:
        print(QUERY)
        return 0
    files = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] not in ("--silence", "--prom", "--now"))]
    if not files:
        print(__doc__)
        return 3
    silence = float(argv[argv.index("--silence") + 1]) if "--silence" in argv else DEFAULT_SILENCE_S
    now = float(argv[argv.index("--now") + 1]) if "--now" in argv else time.time()
    res = monitor([r for f in files for r in _read(f)], now, silence)
    if "--prom" in argv:
        with open(argv[argv.index("--prom") + 1], "w", encoding="utf-8") as fh:
            fh.write(prometheus(res))
    if "--json" in argv:
        print(json.dumps(res, indent=1, sort_keys=True))
    else:
        for m, e in res["endpoints"].items():
            print("%-24s %-30s lost %d %s pressure %s reports %d unreadable %d" % (m, e["status"], e["lost_total"], e["lost"], e["pressure"], e["reports"], e["unreadable_reports"]))
        for a in alerts(res):
            print("ALERT", a)
        print("rows skipped %d" % res["rows_skipped"])
    return exit_code(res)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
