#!/usr/bin/env bash
# Deactivate a tenant: revoke every endpoint that is not already revoked or retired, push the deny list to the gateway,
# then suspend the tenant (default) or offboard it (--offboard, cannot be undone). Users are disabled by the identity step.
# Without --apply it only prints what it would do.
# Usage: bash scripts/tenant_deactivate.sh TENANT [--offboard] [--apply] [--who NAME]
set -u
main() {
  REPO=$(cd "$(dirname "$0")/.." && pwd); cd "$REPO" || return 1
  TENANT=${1:-}; [ $# -gt 0 ] && shift
  MODE=suspend; APPLY=0; WHO="tenant-deactivate:${USER:-operator}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --offboard) MODE=offboard ;;
      --apply) APPLY=1 ;;
      --who) shift; WHO="${1:-$WHO}" ;;
      *) echo "unknown option: $1"; return 2 ;;
    esac
    shift
  done
  case "$TENANT" in ''|*[!A-Za-z0-9_.-]*) echo "usage: scripts/tenant_deactivate.sh TENANT [--offboard] [--apply] [--who NAME]"; return 2 ;; esac
  [ -f .env ] || { echo "no .env in $REPO"; return 1; }
  set -a; . ./.env; set +a
  IMG=$(docker inspect -f '{{.Config.Image}}' ghostit-control) || return 1
  NET=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' ghostit-control | awk '{print $1}')
  [ -n "$IMG" ] && [ -n "$NET" ] || { echo "cannot read the control container"; return 1; }
  PSQL() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
  EPS=$(PSQL "select endpoint_id from endpoints where tenant_id='$TENANT' and status not in ('revoked','retired') order by endpoint_id") || return 1
  N=$(printf '%s' "$EPS" | grep -c .)
  echo "tenant $TENANT: $N endpoint(s) to revoke; then $MODE"
  [ -n "$EPS" ] && printf '%s\n' "$EPS" | sed 's/^/  endpoint /'
  if [ "$APPLY" != 1 ]; then echo "DRY RUN: nothing changed (add --apply)"; return 0; fi
  DONE=0
  for e in $EPS; do
    case "$e" in *[!A-Za-z0-9_.-]*) echo "ABORT: odd endpoint id"; return 1 ;; esac
    out=$(docker run --rm --network "$NET" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD "$IMG" python -m control.cli revoke "$TENANT" "$e" "$WHO" "tenant $MODE" </dev/null 2>&1 | tail -1 | cut -c1-160)
    echo "  $out"
    case "$out" in revoked*) DONE=$((DONE+1)) ;; esac
  done
  [ "$DONE" = "$N" ] || { echo "ABORT: revoked $DONE of $N endpoints; tenant not changed"; return 1; }
  bash "$REPO/scripts/sync_revoked.sh" </dev/null >/dev/null 2>&1; echo "deny list sync: exit $?"
  LEFT=$(PSQL "select count(*) from endpoints where tenant_id='$TENANT' and status not in ('revoked','retired')")
  [ "$LEFT" = 0 ] || { echo "ABORT: $LEFT endpoint(s) still active"; return 1; }
  docker run --rm --network "$NET" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -v "$REPO/db:/app/db:ro" "$IMG" python /app/db/identity.py "${MODE}-tenant" "$TENANT" </dev/null 2>&1 | tail -3 | cut -c1-200
  [ "${PIPESTATUS[0]}" = 0 ] || { echo "identity step failed"; return 1; }
  echo "done: $TENANT $MODE; the gateway refuses its endpoints after the next sync (cron, every 5 minutes)"
}
main "$@"
