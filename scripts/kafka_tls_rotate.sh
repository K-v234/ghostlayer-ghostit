#!/usr/bin/env bash
# Rotates the Redpanda broker TLS certificate (kafka API, port 9094). The CA is NOT changed, so no client needs a restart.
# Default is a dry run: it issues and checks a new certificate in a temporary directory and installs nothing.
#   scripts/kafka_tls_rotate.sh                       dry run
#   scripts/kafka_tls_rotate.sh --apply               install, then prove the broker serves the new certificate
#   scripts/kafka_tls_rotate.sh --apply --restart-if-needed   restart the broker only if it did not reload by itself
#   scripts/kafka_tls_rotate.sh --rollback DIR        put back the files saved in DIR (printed by --apply)
# Needs sudo (CA key, TLS directory), docker, openssl. Private keys are never printed.
# Env: GHOST_KAFKA_TLS_DIR (/etc/ghostit/kafka/tls), GHOST_PKI_DIR (/etc/ghostit/secrets/pki), GHOST_BROKER_CERT_DAYS (730),
#      GHOST_BROKER_CONTAINER (ghostit-redpanda).
TLS=${GHOST_KAFKA_TLS_DIR:-/etc/ghostit/kafka/tls}
PKI=${GHOST_PKI_DIR:-/etc/ghostit/secrets/pki}
DAYS=${GHOST_BROKER_CERT_DAYS:-730}
BROKER=${GHOST_BROKER_CONTAINER:-ghostit-redpanda}
APPLY=0; RESTART=0; ROLLBACK=""

fp_file() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
fp_live() {  # fingerprint of the certificate the broker serves on redpanda:9094, asked from inside the docker network
  local net img
  net=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$BROKER" | awk '{print $1}')
  img=$(docker inspect -f '{{.Config.Image}}' ghostit-alert-enricher)
  docker run --rm --network "$net" --entrypoint python "$img" -c '
import ssl, socket, hashlib
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("redpanda", 9094), timeout=8) as s, ctx.wrap_socket(s, server_hostname="redpanda") as t:
    h = hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest().upper()
    print(":".join(h[i:i+2] for i in range(0, 64, 2)))' </dev/null 2>/dev/null
}
restore() {  # $1 = backup dir
  sudo install -m "$(sudo stat -c %a "$1/broker.key")" -o root -g root "$1/broker.key" "$TLS/broker.key.back" && sudo mv -f "$TLS/broker.key.back" "$TLS/broker.key"
  sudo install -m "$(sudo stat -c %a "$1/broker.crt")" -o root -g root "$1/broker.crt" "$TLS/broker.crt.back" && sudo mv -f "$TLS/broker.crt.back" "$TLS/broker.crt"
}
wait_live() {  # $1 = expected fingerprint, $2 = seconds
  local i
  for i in $(seq 1 $(( $2 / 5 ))); do [ "$(fp_live)" = "$1" ] && return 0; sleep 5; done
  return 1
}
clean() { rm -f "$W/k.key" "$W/k.csr" "$W/k.crt" "$W/ext" "$W/ca.crt"; rmdir "$W" 2>/dev/null; }

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --apply) APPLY=1 ;;
      --restart-if-needed) RESTART=1 ;;
      --rollback) shift; ROLLBACK=${1:-}; [ -n "$ROLLBACK" ] || { echo "--rollback needs the backup directory"; return 2; } ;;
      *) echo "usage: $0 [--apply] [--restart-if-needed] | --rollback DIR"; return 2 ;;
    esac; shift
  done
  sudo -v || return 1
  if [ -n "$ROLLBACK" ]; then
    sudo test -f "$ROLLBACK/broker.crt" && sudo test -f "$ROLLBACK/broker.key" || { echo "ABORT: no saved certificate in $ROLLBACK"; return 1; }
    old=$(sudo cat "$ROLLBACK/broker.crt" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
    restore "$ROLLBACK" || { echo "ROLLBACK FAILED to copy files"; return 1; }
    echo "files restored; waiting for the broker to serve the saved certificate"
    wait_live "$old" 90 && echo "broker serves the restored certificate" || { echo "broker still serves another certificate: restart it with docker restart $BROKER"; return 3; }
    return 0
  fi
  sudo test -f "$TLS/broker.crt" && sudo test -f "$TLS/broker.key" && sudo test -f "$TLS/ca.crt" || { echo "ABORT: broker.crt, broker.key or ca.crt missing in $TLS"; return 1; }
  sudo head -c1 "$PKI/ca.key" >/dev/null 2>&1 || { echo "ABORT: cannot read the CA key in $PKI"; return 1; }
  sudo cmp -s "$PKI/ca.crt" "$TLS/ca.crt" || { echo "ABORT: the CA in $TLS is not the CA in $PKI; this procedure only renews under the same CA"; return 1; }
  docker ps --format '{{.Names}}' | grep -qx "$BROKER" || { echo "ABORT: $BROKER is not running"; return 1; }
  W=$(mktemp -d) || return 1
  trap clean RETURN
  cur_end=$(sudo cat "$TLS/broker.crt" | openssl x509 -noout -enddate | cut -d= -f2)
  echo "current broker certificate ends: $cur_end"
  echo "broker serves now:               $(fp_live)"
  # new key and certificate (same names and SANs as the current one)
  openssl ecparam -name prime256v1 -genkey -noout -out "$W/k.key" 2>/dev/null
  openssl req -new -key "$W/k.key" -subj "/CN=ghost-broker" -out "$W/k.csr" 2>/dev/null
  printf "subjectAltName=DNS:redpanda,DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n" > "$W/ext"
  sudo openssl x509 -req -in "$W/k.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -set_serial "0x$(openssl rand -hex 8)" -days "$DAYS" -sha256 -out "$W/k.crt" -extfile "$W/ext" 2>/dev/null
  sudo chown "$(id -u):$(id -g)" "$W/k.crt" 2>/dev/null
  [ -s "$W/k.crt" ] || { echo "ABORT: could not issue the certificate"; return 1; }
  # checks before anything is installed
  sudo cat "$TLS/ca.crt" > "$W/ca.crt"
  openssl verify -CAfile "$W/ca.crt" "$W/k.crt" >/dev/null 2>&1 || { echo "ABORT: new certificate does not chain to the CA"; return 1; }
  [ "$(openssl x509 -in "$W/k.crt" -noout -pubkey)" = "$(openssl pkey -in "$W/k.key" -pubout 2>/dev/null)" ] || { echo "ABORT: new key does not match the new certificate"; return 1; }
  openssl x509 -in "$W/k.crt" -noout -ext subjectAltName | grep -q 'DNS:redpanda' || { echo "ABORT: SAN lacks redpanda"; return 1; }
  openssl x509 -in "$W/k.crt" -checkend $(( 300 * 86400 )) >/dev/null || { echo "ABORT: new certificate lasts less than 300 days"; return 1; }
  new_fp=$(fp_file "$W/k.crt")
  echo "new certificate ok: chains to the CA, key matches, SAN has redpanda, ends $(openssl x509 -in "$W/k.crt" -noout -enddate | cut -d= -f2)"
  if [ "$APPLY" != 1 ]; then echo "DRY RUN: nothing installed. Run with --apply to install."; return 0; fi
  # install
  B=/etc/ghostit/kafka/tls-backup-$(date +%Y%m%d%H%M%S)
  sudo mkdir -m 700 "$B" && sudo cp -p "$TLS/broker.crt" "$TLS/broker.key" "$B/" || { echo "ABORT: could not save the old files"; return 1; }
  echo "old files saved in $B (undo: $0 --rollback $B)"
  kmode=$(sudo stat -c %a "$TLS/broker.key"); cmode=$(sudo stat -c %a "$TLS/broker.crt")
  sudo install -m "$kmode" -o root -g root "$W/k.key" "$TLS/broker.key.new" && sudo install -m "$cmode" -o root -g root "$W/k.crt" "$TLS/broker.crt.new" || { echo "ABORT: could not stage the new files"; return 1; }
  sudo mv -f "$TLS/broker.key.new" "$TLS/broker.key" && sudo mv -f "$TLS/broker.crt.new" "$TLS/broker.crt" || { echo "FAILED while installing: rolling back"; restore "$B"; return 1; }
  echo "new files installed; waiting up to 90 s for the broker to reload by itself"
  if wait_live "$new_fp" 90; then echo "broker reloaded the new certificate without a restart"
  elif [ "$RESTART" = 1 ]; then
    echo "no automatic reload: restarting $BROKER (clients reconnect; agents keep critical events in their outbox)"
    docker restart "$BROKER" >/dev/null
    wait_live "$new_fp" 120 || { echo "broker does not serve the new certificate after the restart: rolling back"; restore "$B"; docker restart "$BROKER" >/dev/null; return 3; }
    echo "broker serves the new certificate after a restart"
  else
    echo "broker still serves the OLD certificate (it did not reload). The new files are in place: run again with --apply --restart-if-needed, or: docker restart $BROKER"; return 3
  fi
  echo "new certificate fingerprint matches what the broker serves"
  echo "done. Check the platform: docker ps (23 containers, 0 unhealthy) and the pipeline alerts."
}
main "$@"
