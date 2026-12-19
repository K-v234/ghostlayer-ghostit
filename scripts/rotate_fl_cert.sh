#!/usr/bin/env bash
# Renews the federation (FL) service server certificate: new key, same names, installed in place in /etc/ghostit/secrets/fl
# (the container bind-mounts the directory), restarts ghostit-fl, proves that port 9445 serves the NEW certificate and the container is healthy.
# Rolls back on any failure.  Usage: rotate_fl_cert.sh     (DRY_RUN=1 stops after validation)
# Note: a server certificate cannot be revoked; the old key stays trusted by clients until the old certificate expires.
set -u
CA=${CA_DIR:-/etc/ghostit/secrets/pki}; FLD=${FL_DIR:-/etc/ghostit/secrets/fl}; C=${FL_CONTAINER:-ghostit-fl}
HERE=$(cd "$(dirname "$0")" && pwd)
CRT="$FLD/server.crt"; KEY="$FLD/server.key"
ST=""
cleanup() { if [ -n "$ST" ]; then rm -f "$ST/ca.crt" "$ST/ca.key" "$ST/ca.srl" "$ST/fl-server.crt" "$ST/fl-server.key" "$ST/fl-server.csr"; rmdir "$ST" 2>/dev/null; fi; return 0; }
trap cleanup EXIT
fail() { echo "ABORT: $*"; exit 1; }
sans() { openssl x509 -in "$1" -noout -ext subjectAltName | sed -n '2,$p' | tr ',' '\n' | sed -e 's/^ *//' -e 's/^DNS://' -e 's/^IP Address://' | grep -v '^$' | sort; }
served() { echo | timeout 8 openssl s_client -connect 127.0.0.1:9445 2>/dev/null | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2; }
health() { docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$C" 2>/dev/null; }
wait_for() {   # $1 expected serial, $2 seconds: port 9445 serves it and the container is running and healthy
  local i a h
  for i in $(seq 1 $(( $2 / 5 ))); do
    sleep 5; a=$(served); h=$(health)
    if [ "$a" = "$1" ] && [ "$h" = "running healthy" ]; then echo "   9445 serves serial ${1:0:12}..; $C: $h"; return 0; fi
  done
  echo "   not yet: 9445 serves ${a:0:12}, $C: ${h:-?}"; return 1
}
put_pair() { cat "$1" > "$KEY" && cp "$2" "$CRT.new" && chmod 644 "$CRT.new" && mv -f "$CRT.new" "$CRT"; }   # $1 key, $2 certificate
restore_and_restart() { put_pair "$RB/server.key" "$RB/server.crt"; docker restart "$C" >/dev/null; }
rollback() { echo "ROLLING BACK to the previous certificate"; restore_and_restart; if wait_for "$OLDSER" 120; then echo "   previous certificate restored"; else echo "   WARNING: not healthy after the rollback, check $C by hand (old pair in $RB)"; fi; }
command -v openssl >/dev/null || fail "openssl missing"
for f in "$CA/ca.crt" "$CA/ca.key" "$CRT" "$KEY"; do [ -r "$f" ] || fail "cannot read $f"; done
[ -w "$KEY" ] && [ -w "$FLD" ] || fail "cannot write $KEY or the directory $FLD"   # server.crt may be root-owned: the directory owner replaces it by rename
[ "$(docker inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = true ] || fail "$C is not running"
OLDSER=$(openssl x509 -in "$CRT" -noout -serial | cut -d= -f2); OLDEND=$(openssl x509 -in "$CRT" -noout -enddate | cut -d= -f2)
echo "current certificate: serial ${OLDSER:0:12}..  expires $(date -d "$OLDEND" +%F)  ($(( ( $(date -d "$OLDEND" +%s) - $(date +%s) ) / 86400 )) days left)"
[ "$(served)" = "$OLDSER" ] || fail "port 9445 does not serve the installed certificate right now"
[ "$(health)" = "running healthy" ] || fail "$C is not healthy right now ($(health))"
mapfile -t NAMES < <(sans "$CRT"); [ "${#NAMES[@]}" -ge 1 ] || fail "no names found in the current certificate"
umask 077
ST=$(mktemp -d) || fail "mktemp"
ln -s "$CA/ca.crt" "$ST/ca.crt"; ln -s "$CA/ca.key" "$ST/ca.key"
"$HERE/pki.sh" fl "$ST" "${NAMES[@]}" >/dev/null || fail "pki.sh could not issue the certificate"
NC="$ST/fl-server.crt"; NK="$ST/fl-server.key"
openssl verify -CAfile "$CA/ca.crt" "$NC" >/dev/null 2>&1 || fail "new certificate does not verify against the CA"
[ "$(openssl x509 -in "$NC" -noout -pubkey | sha256sum)" = "$(openssl pkey -in "$NK" -pubout | sha256sum)" ] || fail "certificate and key do not belong together"
[ "$(sans "$NC")" = "$(sans "$CRT")" ] || fail "the names (SAN) differ from the current certificate"
[ "$(openssl x509 -in "$NC" -noout -subject)" = "$(openssl x509 -in "$CRT" -noout -subject)" ] || fail "the subject differs from the current certificate"
[ "$(openssl x509 -in "$NC" -noout -issuer)" = "$(openssl x509 -in "$CRT" -noout -issuer)" ] || fail "the issuer differs from the current certificate"
openssl x509 -in "$NC" -noout -ext extendedKeyUsage | grep -q "TLS Web Server Authentication" || fail "new certificate lacks serverAuth"
NEWSER=$(openssl x509 -in "$NC" -noout -serial | cut -d= -f2); NEWEND=$(openssl x509 -in "$NC" -noout -enddate | cut -d= -f2)
[ "$NEWSER" != "$OLDSER" ] || fail "serial did not change"
openssl x509 -in "$NC" -noout -checkend $(( 85 * 86400 )) >/dev/null || fail "new certificate is shorter than 85 days"
echo "new certificate:     serial ${NEWSER:0:12}..  expires $(date -d "$NEWEND" +%F)  names: $(echo "${NAMES[@]}")"
echo "validated: chain, key match, identical names/subject/issuer, serverAuth, serial, lifetime"
[ "${DRY_RUN:-0}" = 1 ] && { echo "DRY RUN: production untouched"; exit 0; }
RB="$HOME/ghostit-cert-rollback/$(date +%Y%m%d-%H%M%S)-fl"; mkdir -p "$RB" && chmod 700 "$HOME/ghostit-cert-rollback" "$RB" || fail "rollback dir"
cp -p "$CRT" "$KEY" "$RB/" || fail "could not back up the current pair"
put_pair "$NK" "$NC" || { restore_and_restart; fail "install failed, old pair restored"; }
echo "installed in place; restarting $C"
docker restart "$C" >/dev/null || { rollback; fail "could not restart $C"; }
wait_for "$NEWSER" 150 || { rollback; fail "the new certificate is not being served or $C is not healthy"; }
echo "ROTATED: $C serves the new certificate and is healthy"
echo "old pair kept in $RB (still trusted by clients until $(date -d "$OLDEND" +%F); delete it when you like)"
