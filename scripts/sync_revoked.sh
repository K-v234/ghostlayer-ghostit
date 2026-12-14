#!/usr/bin/env bash
# Writes the ingest gateway's agent deny list from the database (item 9c): `control.cli sync-revoked` in a short-lived container.
# Run from cron every 5 minutes. Silent when the file is already current; prints one line (with the time) only on a change or a failure.
set -u
REPO="${GHOST_REPO:-$HOME/ghostlayer-ghostit}"
DIR=/etc/ghostit/revoked
cd "$REPO" || exit 1
exec 9>/tmp/ghostit-sync-revoked.lock
flock -n 9 || exit 0
set -a; . ./.env; set +a
[ -d "$DIR" ] || { echo "$(date -Is) $DIR is missing"; exit 1; }
out=$(timeout 90 docker run --rm --network ghostit-network --user "$(stat -c %u:%g "$DIR")" \
  -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -e PYTHONDONTWRITEBYTECODE=1 -v "$DIR:$DIR" \
  --entrypoint python ghostlayer-ghostit-gcrf:latest -m control.cli sync-revoked "$DIR/revoked.txt" </dev/null 2>&1)
rc=$?
case "$out" in *"already current"*) [ $rc = 0 ] && exit 0 ;; esac
echo "$(date -Is) rc=$rc $(printf '%s' "$out" | sed -E 's/(postgresql:\/\/[^:]*:)[^@]*@/\1***@/g' | tail -3 | tr '\n' ' ')"
exit $rc
