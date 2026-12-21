#!/usr/bin/env bash
# Last step of a certificate renewal for an endpoint that holds its own key (see sign_agent_csr.sh): revokes the OLD certificate
# serial at the gateway, and proves the endpoint is really using the NEW one, because its events keep arriving although the old
# serial is revoked. If events stop, the revocation is taken back at once and you are told to roll the endpoint back.
# Usage: revoke_agent_serial.sh <tenant> <endpoint> <old-serial-hex> [new-certificate.crt]
# With the new certificate given, a successful renewal also records it as the one the expiry monitor tracks (agents/<tenant>__<endpoint>.crt)
# and keeps the old copy as .crt.retired, which the monitor ignores; otherwise the old copy would keep alerting as expiring.
# env: CA_DIR (/etc/ghostit/secrets/pki)  ENV_FILE (repo .env; only GHOST_CH_PASSWORD is read from it, it is never sourced)  REVOKED_FILE (/etc/ghostit/revoked/revoked.txt)
#      FLOW_CMD (tests only: a command that prints the number of recent events)
set -u
TENANT=${1:-}; ENDPOINT=${2:-}; SERIAL=${3:-}; NEWCRT=${4:-}
CA=${CA_DIR:-/etc/ghostit/secrets/pki}
REVOKED=${REVOKED_FILE:-/etc/ghostit/revoked/revoked.txt}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/.." && pwd)
[[ "$TENANT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$ENDPOINT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$SERIAL" =~ ^[0-9A-Fa-f]{2,64}$ ]] || { sed -n '2,11p' "$0"; exit 2; }
SERIAL=$(echo "$SERIAL" | tr 'a-f' 'A-F')
fail() { echo "ABORT: $*" >&2; exit 1; }
if [ -n "$NEWCRT" ]; then
  [ -r "$NEWCRT" ] || fail "cannot read $NEWCRT"
  openssl x509 -in "$NEWCRT" -noout -ext subjectAltName 2>/dev/null | grep -qF "URI:spiffe://ghostit.local/tenant/$TENANT/endpoint/$ENDPOINT" || fail "$NEWCRT is not the certificate of $TENANT/$ENDPOINT"
  [ "$(openssl x509 -in "$NEWCRT" -noout -serial | cut -d= -f2 | tr 'a-f' 'A-F')" != "$SERIAL" ] || fail "the new certificate has the serial you are about to revoke"
fi
if [ -z "${FLOW_CMD:-}" ]; then
  ENVF=${ENV_FILE:-$ROOT/.env}
  [ -r "$ENVF" ] || fail "$ENVF not readable"
  GHOST_CH_PASSWORD=$(grep -m1 '^GHOST_CH_PASSWORD=' "$ENVF" | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//")
  [ -n "${GHOST_CH_PASSWORD:-}" ] || fail "GHOST_CH_PASSWORD not found in $ENVF"
fi
flow() {
  if [ -n "${FLOW_CMD:-}" ]; then bash -c "$FLOW_CMD"; return; fi
  docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 \
    -q "SELECT count() FROM ghost_events WHERE received_dt >= now() - INTERVAL 20 SECOND AND customer_id = '$TENANT' AND host = '$ENDPOINT'" </dev/null 2>/dev/null | tail -1
}
wait_flow() {
  local i n
  for i in $(seq 1 $(( $1 / 5 ))); do
    sleep "${STEP_SECONDS:-5}"; n=$(flow)
    if [ "${n:-0}" -gt 0 ] 2>/dev/null; then echo "   events from $ENDPOINT in the last 20 s: $n"; return 0; fi
  done
  return 1
}
[ -w "$REVOKED" ] || [ -w "$(dirname "$REVOKED")" ] || fail "cannot write $REVOKED (run with the rights that own it)"
if grep -qiE "^serial:${SERIAL}\$" "$REVOKED" 2>/dev/null; then echo "serial $SERIAL is already revoked: nothing to do"; exit 0; fi
echo "checking that $ENDPOINT is sending events now"
wait_flow 30 || fail "no events from $ENDPOINT in the last 30 s: not revoking anything while the endpoint is silent"
BK=$(mktemp) || fail "mktemp"; trap 'rm -f "$BK"' EXIT
if [ -e "$REVOKED" ]; then cp -p "$REVOKED" "$BK" || fail "cannot back up $REVOKED"; else : > "$BK"; fi
printf '\n# %s__%s renewed %s: old certificate revoked\nserial:%s\n' "$TENANT" "$ENDPOINT" "$(date +%F)" "$SERIAL" >> "$REVOKED" || fail "cannot write $REVOKED"
echo "old serial $SERIAL revoked at the gateway; waiting for it to take effect"
sleep "${REVOKE_WAIT:-12}"
if wait_flow 60; then
  echo "RENEWED: $ENDPOINT keeps sending although the old serial is revoked, so it is using the new certificate"
  if [ -n "$NEWCRT" ]; then
    REC="$CA/agents/${TENANT}__${ENDPOINT}.crt"
    if [ -e "$REC" ]; then mv -f "$REC" "$REC.retired" || echo "WARNING: could not retire the old record $REC"; fi
    install -m 644 "$NEWCRT" "$REC" && echo "expiry monitor now tracks the new certificate ($REC; the old one is kept as $REC.retired)" || echo "WARNING: could not record the new certificate in $REC"
  fi
  exit 0
fi
cat "$BK" > "$REVOKED"
echo "UNDONE: events stopped after the revocation, so the endpoint was NOT using the new certificate. The old serial is valid again."
echo "On the endpoint run: renew_cert.ps1 -Mode Rollback   (then look at why the new certificate was not used)"
exit 1
