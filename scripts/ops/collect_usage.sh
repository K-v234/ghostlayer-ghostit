#!/bin/bash
# WI-EC-01: read-only usage collector for the VM. Writes usage.json for metering.py. Changes nothing.
# Needs: docker, the ClickHouse and Postgres containers. Output has counts and sizes only, no event content.
set -euo pipefail
CH=${CH:-ghostlayer-ghostit-clickhouse-1}; PG=${PG:-ghostlayer-ghostit-postgres-1}
OUT=${1:-usage.json}
ev=$(docker exec "$CH" clickhouse-client --query "SELECT machine_id, count() FROM ghostit.ghost_events GROUP BY machine_id FORMAT JSONEachRow")
by=$(docker exec "$CH" clickhouse-client --query "SELECT machine_id, sum(length(toString(tuple(*)))) FROM ghostit.ghost_events GROUP BY machine_id FORMAT JSONEachRow")
reg=$(docker exec "$PG" psql -U "${GHOST_PG_USER:-ghostit}" -d "${GHOST_PG_DB:-ghostit}" -At -F $'\t' -c "SELECT endpoint_id, tenant_id FROM endpoints")
disk=$(df -B1 --output=used / | tail -1 | tr -d ' ')
python3 - "$OUT" "$disk" <<PY
import json, sys
def jl(s, k):
    d = {}
    for l in s.strip().splitlines():
        r = json.loads(l); a = list(r.values()); d[a[0]] = int(a[1])
    return d
ev = jl("""$ev""", 0); by = jl("""$by""", 0)
reg = dict(l.split("\t") for l in """$reg""".strip().splitlines() if "\t" in l)
json.dump({"events_by_machine": ev, "bytes_by_machine": by, "registry": reg, "infra": {"disk_bytes_total": int(sys.argv[2])}}, open(sys.argv[1], "w"), indent=1)
print("wrote", sys.argv[1], len(ev), "machines")
PY
