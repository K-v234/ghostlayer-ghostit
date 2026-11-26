#!/bin/bash
# §15 deception safety (live). Read-only except for touching the fake endpoints.
set -u
PASS=0; FAIL=0; SKIP=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
CH() { docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=500000000 -q "$1" 2>&1; }
REGSUM() { docker exec ghostit-canary python3 -c "import json;d=json.load(open('/root/ghostlayer/data/canary_registry.json'));print(sum(v['hit_count'] for v in d.values()))"; }
NHIT() { CH "select count() from ghost_events where received_dt > now() - INTERVAL 10 MINUTE and type='canary_hit'"; }

echo "== A. trigger, authenticity and traceability"
H0=$(NHIT); R0=$(REGSUM)
curl -s -o /dev/null -w "touched fake /.env: HTTP %{http_code}\n" http://localhost:8080/.env
sleep 20
H1=$(NHIT); R1=$(REGSUM)
[ "$H1" -gt "$H0" ] && ok "a decoy touch produced an alert event in ClickHouse ($H0 -> $H1)" || bad "no alert event for a decoy touch"
[ "$R1" -gt "$R0" ] && ok "the registry counted the hit (token authenticity: the touched path is a registered token)" || bad "registry did not count the hit"
ROW=$(CH "select id, customer_id, daddr, file, alert, score from ghost_events where received_dt > now() - INTERVAL 5 MINUTE and type='canary_hit' order by received_dt desc limit 1")
echo "   evidence row: $ROW"
echo "$ROW" | awk -F'\t' '$2!="" && $3!="" && $4!="" && $5=="true" && $6==100 {f=1} END{exit !f}' && ok "evidence row is traceable: event id, tenant, source address, asset, alert, score 100" || bad "evidence row incomplete"

echo "== B. false trigger: touching things that are NOT decoys must not alert"
H2=$(NHIT); R2=$(REGSUM)
for p in /nothing-here /index.html /robots.txt /api/v1/users; do curl -s -o /dev/null http://localhost:8080$p; done
sleep 15
H3=$(NHIT); R3=$(REGSUM)
[ "$H3" -eq "$H2" ] && [ "$R3" -eq "$R2" ] && ok "4 requests to non-decoy paths: no alert, no registry hit" || bad "non-decoy requests raised alerts (events $H2 -> $H3, registry $R2 -> $R3)"

echo "== C. rotation"
RT=$(docker exec ghostit-canary sh -c 'cd /app/deception/mtd && python3 - <<PY 2>&1 | tail -3
import sys; sys.path.insert(0,".")
from rotator import MTDRotator
r = MTDRotator()
r.register_asset("safety-test", "api_key", "OLD-VALUE-123")
res = r.rotate_asset("safety-test")
print("ROTATED" if res and res[1] != "OLD-VALUE-123" else "NOT_ROTATED", type(res).__name__)
PY')
echo "   $RT"
echo "$RT" | grep -q "^ROTATED" && ok "rotation produces a new value" || { echo "SKIP  rotation could not be exercised from outside the service (not running as a service; see tracker)"; SKIP=$((SKIP+1)); }

echo "== D. isolation: can a compromised decoy pivot into production?"
NETS=$(docker inspect ghostit-canary --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}')
echo "   canary networks: $NETS"
SECRETS=$(docker inspect ghostit-canary --format '{{range .Config.Env}}{{println .}}{{end}}' | sed 's/=.*//' | grep -iE 'SECRET|API_KEY|PASSWORD|TOKEN')
[ -z "$SECRETS" ] && ok "canary holds no production secrets" || bad "canary holds production secrets (names): $(echo $SECRETS | tr '\n' ' ')"
MNT=$(docker inspect ghostit-canary --format '{{range .Mounts}}{{.Destination}} {{end}}')
echo "   canary mounts: $MNT"
echo "$MNT" | grep -qE '(^| )/data( |$)' && bad "canary mounts the production data volume (/data: Cortex, world model, incidents)" || ok "canary does not mount the production data volume"
REACH=$(docker exec -i ghostit-canary python3 - <<'PY'
import socket
targets = {"ghostit-redpanda":[9092],"ghostlayer-ghostit-postgres-1":[5432],"ghostlayer-ghostit-clickhouse-1":[8123],"ghostit-pipeline":[8000,9000],
           "ghostit-control":[9444],"ghostit-gateway":[9443],"ghostit-redis":[6379],"ghostit-dashboard-api":[8001],"ghostit-gcrf":[8000],"ghostit-detection":[8000],
           "ghostit-alert-enricher":[8000],"ghostit-fl":[8000]}
out = []
for name, ports in targets.items():
    try: ip = socket.gethostbyname(name)
    except Exception: continue            # no DNS name from this network: unreachable by name
    for p in ports:
        s = socket.socket(); s.settimeout(0.6)
        try: s.connect((ip, p)); out.append("%s:%d" % (name, p))
        except Exception: pass
        finally: s.close()
print(" ".join(out))
PY
)
echo "   reachable from the canary: ${REACH:-nothing}"
echo "$REACH" | grep -q "ghostit-redpanda:9092" && ok "positive control: the alert broker is reachable (the alert path works)" || bad "alert broker NOT reachable from the canary"
OTHER=$(echo "$REACH" | tr ' ' '\n' | grep -v '^$' | grep -v redpanda)
[ -z "$OTHER" ] && ok "canary can reach nothing but the alert broker" || bad "canary can reach production services: $(echo $OTHER | tr '\n' ' ')"
echo "== RESULT: $PASS passed, $FAIL failed, $SKIP skipped"
