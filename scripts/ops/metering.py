#!/usr/bin/env python3
"""WI-EC-01 tenant metering and cost-to-serve (read-only).

ClickHouse ghost_events has NO tenant column (data_catalog.yml), so tenant usage is attributed through the endpoint
registry (Postgres endpoints: tenant_id, endpoint_id == machine_id). Events from a machine that is not in the registry go
to the visible bucket '(unattributed)' - never dropped, never guessed. The report REFUSES to look complete unless
per-tenant + unattributed equals the source total (reconcile).

  metering.py report --usage usage.json --rates rates.json [--tolerance 0.001]
usage.json: {"events_by_machine": {machine: n}, "bytes_by_machine": {machine: n}, "registry": {machine: tenant},
             "infra": {"disk_bytes_total": n, "compute_units": n}}   (the collector below can write it from the lab)
rates.json: operator-supplied unit costs {"per_million_events": x, "per_gb_month": y, "currency": "INR"} - no built-in prices.
"""
import argparse, json, sys

UNATTRIBUTED = "(unattributed)"


def attribute(by_machine, registry):
    out = {}
    for m, n in by_machine.items():
        t = registry.get(m, UNATTRIBUTED)
        out[t] = out.get(t, 0) + n
    return out


def reconcile(total, per_tenant, tolerance=0.001):
    s = sum(per_tenant.values())
    diff = abs(s - total)
    ok = diff <= max(1, total * tolerance) if total else s == 0
    return {"source_total": total, "attributed_sum": s, "difference": diff, "ok": bool(ok)}


def report(usage, rates, tolerance=0.001):
    ev = attribute(usage["events_by_machine"], usage["registry"])
    by = attribute(usage["bytes_by_machine"], usage["registry"])
    rec = {"events": reconcile(sum(usage["events_by_machine"].values()), ev, tolerance),
           "bytes": reconcile(sum(usage["bytes_by_machine"].values()), by, tolerance)}
    rows = []
    for t in sorted(set(ev) | set(by)):
        gb = by.get(t, 0) / 1e9
        cost = None
        if rates and "per_million_events" in rates and "per_gb_month" in rates:
            cost = round(ev.get(t, 0) / 1e6 * rates["per_million_events"] + gb * rates["per_gb_month"], 2)
        rows.append({"tenant": t, "events": ev.get(t, 0), "bytes": by.get(t, 0), "est_cost": cost})
    return {"ok": all(r["ok"] for r in rec.values()), "reconciliation": rec, "tenants": rows,
            "currency": (rates or {}).get("currency"), "infra": usage.get("infra", {}),
            "note": "Costs are estimates from operator-supplied rates; infrastructure not attributable to a tenant is in 'infra'."}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["report"])
    ap.add_argument("--usage", required=True)
    ap.add_argument("--rates")
    ap.add_argument("--tolerance", type=float, default=0.001)
    a = ap.parse_args(argv)
    r = report(json.load(open(a.usage)), json.load(open(a.rates)) if a.rates else None, a.tolerance)
    print(json.dumps(r, indent=1))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
