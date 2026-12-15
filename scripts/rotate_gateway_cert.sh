#!/usr/bin/env bash
# Renews the gateway/control server certificate (new key, same names), installs it in place (the containers bind-mount single files),
# restarts the containers that load it and proves that both ports serve the NEW certificate and that events keep flowing.
# Rolls back on any failure.  Usage: rotate_gateway_cert.sh [tenant for the flow check]     (DRY_RUN=1 stops after validation)
# env: CA_DIR (/etc/ghostit/secrets/pki)  GW_CONTAINERS ("ghostit-gateway ghostit-control")  ENV_FILE (repo .env; only GHOST_CH_PASSWORD is read, never sourced)
# Note: a server certificate cannot be revoked; the old key stays trusted by agents until the old certificate expires.
set -u
TENANT=${1:-customer-test-001}
CA=${CA_DIR:-/etc/ghostit/secrets/pki}; CONTAINERS=${GW_CONTAINERS:-"ghostit-gateway ghostit-control"}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/.." && pwd); ENVF=${ENV_FILE:-$ROOT/.env}
CRT="$CA/gateway.crt"; KEY="$CA/gateway.key"
[[ "$TENANT" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { sed -n '2,5p' "$0"; exit 2; }
ST=""
cleanup() { if [ -n "$ST" ]; then rm -f "$ST/ca.crt" "$ST/ca.key" "$ST/ca.srl" "$ST/gateway.crt" "$ST/gateway.key" "$ST/gateway.csr"; rmdir "$ST" 2>/dev/null; fi; return 0; }
trap cleanup EXIT
fail() { echo "ABORT: $*"; exit 1; }
sans() { openssl x509 -in "$1" -noout -ext subjectAltName | sed -n '2,$p' | tr ',' '\n' | sed -e 's/^ *//' -e 's/^DNS://' -e 's/^IP Address://' | grep -v '^$' | sort; }
served() { echo | timeout 8 openssl s_client -connect "127.0.0.1:$1" 2>/dev/null | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2; }
ips() { for c in $CONTAINERS; do docker inspect -f '{{.Name}} {{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c"; done; }
flow() {
  docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 \
    -q "SELECT count() FROM ghost_events WHERE received_dt >= now() - INTERVAL 20 SECOND AND customer_id = '$TENANT'" </dev/null 2>/dev/null | tail -1
}
wait_for() {   # $1 expected serial, $2 seconds: both ports serve it and events flow
  local i n a b
  for i in $(seq 1 $(( $2 / 5 ))); do
    sleep 5; a=$(served 9443); b=$(served 9444); n=$(flow)
    if [ "$a" = "$1" ] && [ "$b" = "$1" ] && [ "${n:-0}" -gt 0 ] 2>/dev/null; then echo "   9443 and 9444 serve serial ${1:0:12}..; events from $TENANT in the last 20 s: $n"; return 0; fi
  done
  echo "   not yet: 9443 serves ${a:0:12}, 9444 serves ${b:0:12}, events in last 20 s: ${n:-?}"; return 1
}
restore_and_restart() { cat "$RB/gateway.key" > "$KEY"; cat "$RB/gateway.crt" > "$CRT"; for c in $CONTAINERS; do docker restart "$c" >/dev/null; done; }
rollback() { echo "ROLLING BACK to the previous certificate"; restore_and_restart; if wait_for "$OLDSER" 90; then echo "   previous certificate restored"; else echo "   WARNING: not healthy after the rollback, look at docker logs"; fi; }
command -v openssl >/dev/null || fail "openssl missing"
for f in "$CA/ca.crt" "$CA/ca.key" "$CRT" "$KEY" "$ENVF"; do [ -r "$f" ] || fail "cannot read $f"; done
GHOST_CH_PASSWORD=$(grep -m1 '^GHOST_CH_PASSWORD=' "$ENVF" | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//")
[ -n "${GHOST_CH_PASSWORD:-}" ] || fail "GHOST_CH_PASSWORD not found in $ENVF"
for c in $CONTAINERS; do [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || fail "$c is not running"; done
OLDSER=$(openssl x509 -in "$CRT" -noout -serial | cut -d= -f2); OLDEND=$(openssl x509 -in "$CRT" -noout -enddate | cut -d= -f2)
echo "current certificate: serial ${OLDSER:0:12}..  expires $(date -d "$OLDEND" +%F)  ($(( ( $(date -d "$OLDEND" +%s) - $(date +%s) ) / 86400 )) days left)"
[ "$(served 9443)" = "$OLDSER" ] && [ "$(served 9444)" = "$OLDSER" ] || fail "ports 9443/9444 do not serve the installed certificate right now"
mapfile -t NAMES < <(sans "$CRT"); [ "${#NAMES[@]}" -ge 1 ] || fail "no names found in the current certificate"
umask 077
ST=$(mktemp -d) || fail "mktemp"
ln -s "$CA/ca.crt" "$ST/ca.crt"; ln -s "$CA/ca.key" "$ST/ca.key"
"$HERE/pki.sh" gateway "$ST" "${NAMES[@]}" >/dev/null || fail "pki.sh could not issue the certificate"
NC="$ST/gateway.crt"; NK="$ST/gateway.key"
openssl verify -CAfile "$CA/ca.crt" "$NC" >/dev/null 2>&1 || fail "new certificate does not verify against the CA"
[ "$(openssl x509 -in "$NC" -noout -pubkey | sha256sum)" = "$(openssl pkey -in "$NK" -pubout | sha256sum)" ] || fail "certificate and key do not belong together"
[ "$(sans "$NC")" = "$(sans "$CRT")" ] || fail "the names (SAN) differ from the current certificate"
NEWSER=$(openssl x509 -in "$NC" -noout -serial | cut -d= -f2); NEWEND=$(openssl x509 -in "$NC" -noout -enddate | cut -d= -f2)
[ "$NEWSER" != "$OLDSER" ] || fail "serial did not change"
openssl x509 -in "$NC" -noout -checkend $(( 85 * 86400 )) >/dev/null || fail "new certificate is shorter than 85 days"
echo "new certificate:     serial ${NEWSER:0:12}..  expires $(date -d "$NEWEND" +%F)  names: $(echo "${NAMES[@]}")"
echo "validated: chain, key match, identical names, serial, lifetime"
[ "${DRY_RUN:-0}" = 1 ] && { echo "DRY RUN: production untouched"; exit 0; }
RB="$HOME/ghostit-cert-rollback/$(date +%Y%m%d-%H%M%S)-gateway"; mkdir -p "$RB" && chmod 700 "$HOME/ghostit-cert-rollback" "$RB" || fail "rollback dir"
cp -p "$CRT" "$KEY" "$RB/" || fail "could not back up the current pair"
IPS_BEFORE=$(ips)
T0=$(date '+%F %T')
cat "$NK" > "$KEY" && cat "$NC" > "$CRT" || { restore_and_restart; fail "install failed, old pair restored"; }
echo "installed in place; restarting: $CONTAINERS"
for c in $CONTAINERS; do docker restart "$c" >/dev/null || { rollback; fail "could not restart $c"; }; done
if [ "$(ips)" != "$IPS_BEFORE" ]; then echo "container addresses changed:"; echo "$IPS_BEFORE"; ips; rollback; fail "addresses differ (the agent allow-list names them)"; fi
wait_for "$NEWSER" 120 || { rollback; fail "the new certificate is not being served or events do not flow"; }
n=$(sudo -n journalctl -u ghostit-agent --since "$T0" --no-pager 2>/dev/null | grep -ciE 'tls|certificate|handshake'); echo "agent log lines mentioning tls/certificate since the restart: ${n:-n/a (no sudo)}"
echo "ROTATED: gateway and control serve the new certificate, addresses unchanged, events flow"
echo "old pair kept in $RB (still trusted by agents until $(date -d "$OLDEND" +%F); delete it when you like)"
