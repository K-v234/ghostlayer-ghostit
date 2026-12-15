#!/usr/bin/env bash
# Renews one agent client certificate (new key, same identity), installs it, restarts the agent and proves the agent now
# presents the NEW certificate: the old serial goes on the gateway revocation list and events must keep flowing.
# Rolls back on any failure.  Usage: rotate_agent_cert.sh <tenant> <endpoint> [days]     (DRY_RUN=1 stops after validation)
# env: ENV_FILE (repo .env; only GHOST_CH_PASSWORD is read from it, it is never sourced)  CA_DIR (/etc/ghostit/secrets/pki)  AGENT_SERVICE (ghostit-agent)  REVOKED_FILE (/etc/ghostit/revoked/revoked.txt)
# Run as the user that owns CA_DIR; sudo is needed only for restarting the service. The CA key is symlinked, never copied.
set -u
TENANT=${1:-}; ENDPOINT=${2:-}; DAYS=${3:-30}
CA=${CA_DIR:-/etc/ghostit/secrets/pki}; SVC=${AGENT_SERVICE:-ghostit-agent}; REVOKED=${REVOKED_FILE:-/etc/ghostit/revoked/revoked.txt}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/.." && pwd)
[[ "$TENANT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$ENDPOINT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$DAYS" =~ ^[0-9]{1,4}$ ]] && [ "$DAYS" -ge 7 ] || { sed -n '2,6p' "$0"; exit 2; }
NAME="${TENANT}__${ENDPOINT}"; CRT="$CA/agents/$NAME.crt"; KEY="$CA/agents/$NAME.key"
ST=""
cleanup() { if [ -n "$ST" ]; then rm -f "$ST/ca.crt" "$ST/ca.key" "$ST/ca.srl" "$ST/agents/$NAME.crt" "$ST/agents/$NAME.key"; rmdir "$ST/agents" "$ST" 2>/dev/null; fi; return 0; }
trap cleanup EXIT
fail() { echo "ABORT: $*"; exit 1; }
flow() {
  docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 \
    -q "SELECT count() FROM ghost_events WHERE received_dt >= now() - INTERVAL 20 SECOND AND customer_id = '$TENANT'" </dev/null 2>/dev/null | tail -1
}
wait_flow() {
  local i n
  for i in $(seq 1 $(( $1 / 5 ))); do
    sleep 5; n=$(flow)
    if [ "${n:-0}" -gt 0 ] 2>/dev/null && systemctl is-active --quiet "$SVC"; then echo "   events from $TENANT in the last 20 s: $n"; return 0; fi
  done
  return 1
}
rollback() {
  echo "ROLLING BACK to the previous certificate"
  cp -p "$RB/$NAME.crt" "$CRT"; cp -p "$RB/$NAME.key" "$KEY"
  [ -f "${REVBAK:-/nonexistent}" ] && cp -p "$REVBAK" "$REVOKED"
  sudo systemctl restart "$SVC"
  if wait_flow 60; then echo "   previous certificate restored, events flow"; else echo "   WARNING: events do not flow after the rollback, look at: journalctl -u $SVC"; fi
}
command -v openssl >/dev/null || fail "openssl missing"
for f in "$CA/ca.crt" "$CA/ca.key" "$CRT" "$KEY"; do [ -r "$f" ] || fail "cannot read $f (run as the CA owner)"; done
ENVF=${ENV_FILE:-$ROOT/.env}
[ -r "$ENVF" ] || fail "$ENVF not readable"
GHOST_CH_PASSWORD=$(grep -m1 '^GHOST_CH_PASSWORD=' "$ENVF" | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//")
[ -n "${GHOST_CH_PASSWORD:-}" ] || fail "GHOST_CH_PASSWORD not found in $ENVF"
OLDSER=$(openssl x509 -in "$CRT" -noout -serial | cut -d= -f2); OLDEND=$(openssl x509 -in "$CRT" -noout -enddate | cut -d= -f2)
echo "current certificate: serial ${OLDSER:0:12}..  expires $(date -d "$OLDEND" +%F)  ($(( ( $(date -d "$OLDEND" +%s) - $(date +%s) ) / 86400 )) days left)"
umask 077
ST=$(mktemp -d) || fail "mktemp"
ln -s "$CA/ca.crt" "$ST/ca.crt"; ln -s "$CA/ca.key" "$ST/ca.key"
"$HERE/pki.sh" agent "$ST" "$TENANT" "$ENDPOINT" "$DAYS" >/dev/null || fail "pki.sh could not issue the certificate"
NC="$ST/agents/$NAME.crt"; NK="$ST/agents/$NAME.key"
openssl verify -CAfile "$CA/ca.crt" "$NC" >/dev/null 2>&1 || fail "new certificate does not verify against the CA"
[ "$(openssl x509 -in "$NC" -noout -pubkey | sha256sum)" = "$(openssl pkey -in "$NK" -pubout | sha256sum)" ] || fail "new certificate and key do not belong together"
openssl x509 -in "$NC" -noout -ext subjectAltName | grep -qF "URI:spiffe://ghostit.local/tenant/$TENANT/endpoint/$ENDPOINT" || fail "identity URI differs"
NEWSER=$(openssl x509 -in "$NC" -noout -serial | cut -d= -f2); NEWEND=$(openssl x509 -in "$NC" -noout -enddate | cut -d= -f2)
[ "$NEWSER" != "$OLDSER" ] || fail "serial did not change"
[ "$(date -d "$NEWEND" +%s)" -gt "$(date -d "$OLDEND" +%s)" ] || fail "new certificate does not last longer"
openssl x509 -in "$NC" -noout -checkend $(( (DAYS - 1) * 86400 )) >/dev/null || fail "new certificate is shorter than requested"
echo "new certificate:     serial ${NEWSER:0:12}..  expires $(date -d "$NEWEND" +%F)  validated: chain, key match, identity URI, serial, lifetime"
[ "${DRY_RUN:-0}" = 1 ] && { echo "DRY RUN: production untouched"; exit 0; }
RB="$HOME/ghostit-cert-rollback/$(date +%Y%m%d-%H%M%S)-$NAME"; mkdir -p "$RB" && chmod 700 "$HOME/ghostit-cert-rollback" "$RB" || fail "rollback dir"
cp -p "$CRT" "$KEY" "$RB/" || fail "could not back up the current pair"
install -m 600 "$NK" "$KEY.new" && install -m 600 "$NC" "$CRT.new" && mv -f "$KEY.new" "$KEY" && mv -f "$CRT.new" "$CRT" || { cp -p "$RB/$NAME.crt" "$CRT"; cp -p "$RB/$NAME.key" "$KEY"; fail "install failed, old pair restored"; }
echo "installed; restarting $SVC (events wait in its outbox)"
sudo systemctl restart "$SVC" || { rollback; fail "restart failed"; }
wait_flow 90 || { rollback; fail "no events after the restart with the new certificate"; }
REVBAK="$RB/revoked.txt.before"; cp -p "$REVOKED" "$REVBAK" || { rollback; fail "cannot read the revocation file"; }
printf '\n# %s rotated %s: old certificate revoked\nserial:%s\n' "$NAME" "$(date +%F)" "$OLDSER" >> "$REVOKED" || { rollback; fail "cannot write the revocation file"; }
echo "old serial revoked at the gateway; waiting for it to take effect"
sleep 12
wait_flow 60 || { rollback; fail "events stopped after the old serial was revoked: the agent was not using the new certificate"; }
echo "ROTATED: the agent runs on the new certificate (proved: events flow although the old serial is revoked)"
echo "old pair kept in $RB (revoked, no longer usable; delete it when you like)"
