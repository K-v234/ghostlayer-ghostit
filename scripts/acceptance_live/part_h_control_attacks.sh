#!/usr/bin/env bash
# Part H: live adversarial test of the command channel (port 9444). Run on the VM by an operator with sudo; it needs the control service,
# the PKI under /etc/ghostit/secrets/pki and the repo .env. It issues one 1-day attacker certificate for customer-test-003/zz-attacker,
# builds a rogue CA and an expired certificate, runs the attacks, revokes the attacker endpoint, then deletes every certificate and key it made.
# The attacker endpoint row stays (status revoked). The deny list for the gateway is never touched.
main() {
  REPO=$(cd "$(dirname "$0")/../.." && pwd); cd "$REPO" || return 1
  PKI=/etc/ghostit/secrets/pki; AG=$PKI/agents/customer-test-003__zz-attacker
  sudo -v || return 1
  set -a; . ./.env; set +a
  docker ps --format '{{.Names}}' | grep -qx ghostit-control || { echo "ABORT: control service is not running"; return 1; }
  sudo head -c1 "$PKI/ca.key" >/dev/null 2>&1 || { echo "ABORT: cannot read the CA key"; return 1; }
  T=$(mktemp -d); umask 077
  IMG=$(docker inspect -f '{{.Config.Image}}' ghostit-control); NET=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' ghostit-control | awk '{print $1}')
  pg() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
  cleanup() { sudo rm -f "$AG.crt" "$AG.key" "$AG.csr"; find "$T" -maxdepth 1 -type f -delete; rmdir "$T" 2>/dev/null; }
  sudo bash scripts/pki.sh agent "$PKI" customer-test-003 zz-attacker 1 >/dev/null || { echo "ABORT: could not issue the attacker certificate"; cleanup; return 1; }
  sudo cat "$AG.crt" > "$T/att.crt"; sudo cat "$AG.key" > "$T/att.key"; sudo cat "$PKI/ca.crt" > "$T/ca.crt"
  # rogue CA + a certificate claiming a real identity
  openssl ecparam -name prime256v1 -genkey -noout -out "$T/rogueca.key"
  openssl req -x509 -new -key "$T/rogueca.key" -subj "/CN=rogue-ca" -days 1 -out "$T/rogueca.crt" 2>/dev/null
  openssl ecparam -name prime256v1 -genkey -noout -out "$T/rogue.key"
  openssl req -new -key "$T/rogue.key" -subj "/CN=vm-test" -out "$T/rogue.csr"
  printf "subjectAltName=URI:spiffe://ghostit.local/tenant/customer-test-001/endpoint/vm-test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > "$T/ext"
  openssl x509 -req -in "$T/rogue.csr" -CA "$T/rogueca.crt" -CAkey "$T/rogueca.key" -set_serial 5 -days 1 -sha256 -out "$T/rogue.crt" -extfile "$T/ext" 2>/dev/null
  # expired certificate signed by the real CA (needs openssl with -not_before)
  if openssl x509 -help 2>&1 | grep -q not_before; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$T/exp.key"
    openssl req -new -key "$T/exp.key" -subj "/CN=zz-attacker" -out "$T/exp.csr"
    printf "subjectAltName=URI:spiffe://ghostit.local/tenant/customer-test-003/endpoint/zz-attacker\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" > "$T/ext2"
    sudo openssl x509 -req -in "$T/exp.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -set_serial 0x7a1101 -not_before 20251201000000Z -not_after 20251202000000Z -sha256 -out "$T/exp.crt" -extfile "$T/ext2" 2>/dev/null
    sudo chown "$(id -u):$(id -g)" "$T/exp.crt" 2>/dev/null
    [ -s "$T/exp.crt" ] || rm -f "$T/exp.crt" "$T/exp.key"
  fi
  chmod 644 "$T"/*
  cp "$REPO/scripts/acceptance_live/ctl_attack.py" "$T/ctl_attack.py" 2>/dev/null
  FOREIGN=$(pg "SELECT command_id FROM commands WHERE tenant_id='customer-test-001' LIMIT 1")
  [ -n "$FOREIGN" ] || FOREIGN=none
  BEFORE=$([ "$FOREIGN" = none ] && echo none || pg "SELECT md5(row_to_json(c)::text) FROM commands c WHERE command_id='$FOREIGN'")
  RUN() { docker run --rm --network host --entrypoint python -v "$T:/c:ro" "$IMG" /c/ctl_attack.py "$@" </dev/null 2>&1 | grep -E '^(PASS|FAIL|SKIP)\|'; }
  # a previous run leaves the attacker endpoint revoked: lift that first so this run starts from a known state
  CLI_IMG=""; MNT=()
  for cand in "$IMG" ghostlayer-ghostit-control; do
    docker image inspect "$cand" >/dev/null 2>&1 || continue
    docker run --rm --entrypoint python "$cand" -c "import control.revocation" </dev/null >/dev/null 2>&1 && { CLI_IMG=$cand; break; }
  done
  if [ -z "$CLI_IMG" ]; then CLI_IMG=$IMG; MNT=(-v "$REPO/control/revocation.py:/app/control/revocation.py:ro" -v "$REPO/control/cli.py:/app/control/cli.py:ro"); fi
  docker run --rm --network "$NET" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD "${MNT[@]}" "$CLI_IMG" python -m control.cli reinstate customer-test-003 zz-attacker part-h "re-run" </dev/null 2>&1 | tail -1 | cut -c1-120
  echo "== attacks as customer-test-003/zz-attacker and as unauthenticated parties =="
  RUN main "$FOREIGN" | tee "$T/res.txt"
  AFTER=$([ "$FOREIGN" = none ] && echo none || pg "SELECT md5(row_to_json(c)::text) FROM commands c WHERE command_id='$FOREIGN'")
  if [ "$BEFORE" = "$AFTER" ]; then echo "PASS|the other endpoint's command record is unchanged|$FOREIGN"; else echo "FAIL|the other endpoint's command record CHANGED|$FOREIGN"; fi | tee -a "$T/res.txt"
  echo "== revoke the attacker endpoint and try again =="
  # the revoke command may be newer than the running image: use an image that has it, else mount the two source files into the running image
  CLI_IMG=""; MNT=()
  for cand in "$IMG" ghostlayer-ghostit-control; do
    docker image inspect "$cand" >/dev/null 2>&1 || continue
    docker run --rm --entrypoint python "$cand" -c "import control.revocation" </dev/null >/dev/null 2>&1 && { CLI_IMG=$cand; break; }
  done
  if [ -z "$CLI_IMG" ]; then CLI_IMG=$IMG; MNT=(-v "$REPO/control/revocation.py:/app/control/revocation.py:ro" -v "$REPO/control/cli.py:/app/control/cli.py:ro"); echo "revoke runs from the repo source mounted into $IMG"; else echo "revoke runs from image $CLI_IMG"; fi
  docker run --rm --network "$NET" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD "${MNT[@]}" "$CLI_IMG" python -m control.cli revoke customer-test-003 zz-attacker part-h "live attack test" </dev/null 2>&1 | tail -1 | cut -c1-120
  RUN revoked | tee -a "$T/res.txt"
  P=$(grep -c '^PASS|' "$T/res.txt"); F=$(grep -c '^FAIL|' "$T/res.txt"); S=$(grep -c '^SKIP|' "$T/res.txt")
  cleanup
  echo "== certificates and keys made by this test deleted: $([ -e "$AG.crt" ] && echo NO || echo yes) =="
  echo "containers: $(docker ps -q | wc -l)  unhealthy: $(docker ps --format '{{.Status}}' | grep -c unhealthy)"
  echo "RESULT: $P passed, $F failed, $S skipped"
  [ "$F" = 0 ] && [ "$P" -ge 9 ]
}
main "$@"
