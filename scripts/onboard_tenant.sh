#!/usr/bin/env bash
# Ghost IT tenant onboarding: one tenant and one endpoint, from nothing to an enrollment folder for install.sh.
#   scripts/onboard_tenant.sh <tenant_id> "<display name>" <endpoint_id> [--apply] [--days N] [--actions a,b,c] [--out DIR]
# Without --apply it only checks and prints the plan. Run on the host that holds the CA (/etc/ghostit/secrets/pki), as the
# normal user (it uses sudo only to read the CA and write the certificate). Needs the repo .env and a running Postgres.
# Result: <out>/<tenant>__<endpoint>/ holding ca.crt, the endpoint certificate and key, and the command-trust files.
# Move that folder to the endpoint over a secure channel, then run agent-releases/install.sh there (the script prints the line).
set -u
REPO="${GHOST_REPO:-$HOME/ghostlayer-ghostit}"
PKI="${GHOST_PKI_DIR:-/etc/ghostit/secrets/pki}"
TRUST="$REPO/control/trust"

usage() { sed -n '2,8p' "$0"; return 2; }

main() {
  [ $# -ge 3 ] || { usage; return 2; }
  local TENANT="$1" NAME="$2" ENDPOINT="$3"; shift 3
  local APPLY=0 DAYS=30 ACTIONS="ping,report_status,probe_collector" OUT="$HOME/ghostit-enroll"
  while [ $# -gt 0 ]; do
    case "$1" in
      --apply) APPLY=1 ;;
      --days) DAYS="${2:-}"; shift ;;
      --actions) ACTIONS="${2:-}"; shift ;;
      --out) OUT="${2:-}"; shift ;;
      *) echo "unknown option: $1"; usage; return 2 ;;
    esac
    shift
  done
  [[ "$TENANT" =~ ^[a-z0-9][a-z0-9_-]{1,62}$ ]] || { echo "ERROR: tenant id must match ^[a-z0-9][a-z0-9_-]{1,62}\$"; return 2; }
  [[ "$ENDPOINT" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "ERROR: endpoint id must match ^[A-Za-z0-9._-]{1,128}\$"; return 2; }
  [[ "$DAYS" =~ ^[0-9]{1,4}$ ]] && [ "$DAYS" -ge 1 ] || { echo "ERROR: --days must be a number"; return 2; }
  [[ "$ACTIONS" =~ ^[a-z_,]+$ ]] || { echo "ERROR: --actions must be comma separated action names"; return 2; }
  [ -n "$NAME" ] || { echo "ERROR: display name is empty"; return 2; }
  cd "$REPO" || { echo "ERROR: repo not found: $REPO"; return 1; }
  [ -f .env ] || { echo "ERROR: $REPO/.env missing"; return 1; }
  set -a; . ./.env; set +a
  REPO="${GHOST_REPO:-$HOME/ghostlayer-ghostit}"; PKI="${GHOST_PKI_DIR:-/etc/ghostit/secrets/pki}"; TRUST="$REPO/control/trust"

  local BUNDLE="$OUT/${TENANT}__${ENDPOINT}" BASE="$PKI/agents/${TENANT}__${ENDPOINT}" BAD=0
  pg() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
  ok() { echo "  ok    $1"; }
  bad() { echo "  FAIL  $1"; BAD=$((BAD+1)); }

  echo "== preflight: tenant $TENANT, endpoint $ENDPOINT =="
  sudo -v || return 1
  sudo head -c1 "$PKI/ca.key" >/dev/null 2>&1 && sudo head -c1 "$PKI/ca.crt" >/dev/null 2>&1 && ok "CA readable in $PKI" || bad "CA not readable in $PKI (ca.crt and ca.key must exist there)"
  for f in command_trust.json command_trust.anchor.json; do [ -s "$TRUST/$f" ] && ok "trust file $f" || bad "missing $TRUST/$f"; done
  [ "$(pg 'select 1' 2>/dev/null)" = 1 ] && ok "Postgres answers" || bad "Postgres does not answer"
  [ "$(pg "select count(*) from tenants where tenant_id='$TENANT'" 2>/dev/null)" = 0 ] && ok "tenant does not exist yet" || bad "tenant already exists (or the check failed)"
  sudo test -e "$BASE.crt" && bad "certificate already exists: $BASE.crt" || ok "no certificate for this endpoint yet"
  [ -e "$BUNDLE" ] && bad "bundle folder already exists: $BUNDLE" || ok "bundle folder is free"
  docker image inspect ghostlayer-ghostit-control:latest >/dev/null 2>&1 && ok "control image present" || bad "control image missing"
  docker network inspect ghostit-network >/dev/null 2>&1 && ok "ghostit-network present" || bad "ghostit-network missing"
  echo
  echo "== plan =="
  echo "  1. create tenant $TENANT (\"$NAME\") with db/identity.py create-tenant (audited)"
  echo "  2. publish the default policy: $ACTIONS"
  echo "  3. issue the endpoint certificate for $ENDPOINT, $DAYS days (pki.sh agent)"
  echo "  4. assemble $BUNDLE and print the install line"
  [ "$BAD" = 0 ] || { echo; echo "ABORT: $BAD preflight check(s) failed; nothing was changed"; return 1; }
  [ "$APPLY" = 1 ] || { echo; echo "dry run only; add --apply to do it"; return 0; }

  echo; echo "== applying =="
  local CID; CID=$(docker image inspect -f '{{.Id}}' ghostlayer-ghostit-control:latest)
  docker run --rm --network ghostit-network --user "$(id -u):$(id -g)" -e PYTHONDONTWRITEBYTECODE=1 \
    -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -v "$REPO/db:/idb:ro" --entrypoint python3 "$CID" \
    /idb/identity.py create-tenant "$TENANT" "$NAME" </dev/null 2>&1 | grep -v 'unknown PostgreSQL timezone' | tail -2
  [ "$(pg "select count(*) from tenants where tenant_id='$TENANT'")" = 1 ] || { echo "ABORT: tenant was not created; nothing else was done"; return 1; }
  echo "  tenant created"

  local C="docker compose -f docker-compose.yml -f docker-compose.blueprint.yml -f docker-compose.postgres.yml -f docker-compose.clickhouse.yml -f docker-compose.gcrf.yml -f docker-compose.control.yml"
  $C run --rm --no-deps --user "$(id -u):$(id -g)" -v "$TRUST:/app/control/trust" -v "$HOME/.ghostit-keys:/keys" control \
    python -m control.cli policy "$TENANT" "$ACTIONS" --actor onboard </dev/null 2>&1 | grep -v 'level=warning' | tail -2
  echo "  policy published"

  sudo bash "$REPO/scripts/pki.sh" agent "$PKI" "$TENANT" "$ENDPOINT" "$DAYS" | sed -E 's/^agent certificate: .*\/agents\//agent certificate: agents\//'
  umask 077
  mkdir -p "$BUNDLE" || return 1
  sudo cat "$PKI/ca.crt" > "$BUNDLE/ca.crt"
  sudo cat "$BASE.crt" > "$BUNDLE/${TENANT}__${ENDPOINT}.crt"
  sudo cat "$BASE.key" > "$BUNDLE/${TENANT}__${ENDPOINT}.key"
  for f in command_trust.json command_trust.anchor.json command_trust.json.trust.sig; do [ -s "$TRUST/$f" ] && cp "$TRUST/$f" "$BUNDLE/$f"; done
  chmod 600 "$BUNDLE"/*.key; chmod 644 "$BUNDLE"/*.crt "$BUNDLE"/command_trust* 2>/dev/null
  openssl verify -CAfile "$BUNDLE/ca.crt" "$BUNDLE/${TENANT}__${ENDPOINT}.crt" 2>&1 | sed 's#^.*/##'
  echo "  enrollment folder: $BUNDLE ($(ls "$BUNDLE" | wc -l) files)"
  echo
  echo "== next, on the endpoint (after moving $BUNDLE there over a secure channel) =="
  echo "  sudo GHOST_RELEASE_DIR=<release folder> GHOST_ENROLL_DIR=<folder> GHOST_CUSTOMER_ID=$TENANT GHOST_ENDPOINT_ID=$ENDPOINT \\"
  echo "       GHOST_GW_URL=${GHOST_GW_URL:-https://<gateway>:9443} GHOST_CONTROL_URL=${GHOST_CONTROL_URL:-https://<control>:9444} ./install.sh install"
  echo "  then on the server: the endpoint appears with: control.cli endpoints   (status after its first connection)"
  echo "  the key in the folder is secret: delete the folder here once it is on the endpoint."
}
main "$@"
