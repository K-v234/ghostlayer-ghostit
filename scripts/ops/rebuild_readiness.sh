#!/usr/bin/env bash
# "If this machine vanished tonight, could we rebuild it?"  Read-only: checks that every piece a rebuild needs exists and is recent.
# Prints names and ages only, never the contents of any key or secret. Exit 1 if anything needed is MISSING.
#   rebuild_readiness.sh              (run on the VM, in the repo)
# Paths can be overridden for testing: GHOST_BACKUP_DIR GHOST_BACKUP_KEY GHOST_OFFHOST_STAMP GHOST_SEALED_DIR GHOST_ENV_FILE GHOST_ETC_DIR GHOST_BACKUP_MAX_AGE_H GHOST_OFFHOST_MAX_AGE_DAYS
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BK="${GHOST_BACKUP_DIR:-$HOME/ghostit-backups}"; KEYF="${GHOST_BACKUP_KEY:-$HOME/.ghostit-backup.key}"
STAMP="${GHOST_OFFHOST_STAMP:-$HOME/.ghostit-offhost-last}"; SEAL="${GHOST_SEALED_DIR:-$HOME/.ghostit-keys}"
ENVF="${GHOST_ENV_FILE:-$REPO/.env}"; ETC="${GHOST_ETC_DIR:-/etc/ghostit}"
MAXH="${GHOST_BACKUP_MAX_AGE_H:-12}"; MAXD="${GHOST_OFFHOST_MAX_AGE_DAYS:-8}"
bad=0
row() { printf '%-9s %-34s %s\n' "$1" "$2" "$3"; [ "$1" = MISSING ] && bad=1; return 0; }
age_h() { echo $(( ($(date +%s) - $(stat -c %Y "$1")) / 3600 )); }

L=$(ls -t "$BK"/*.dump.enc 2>/dev/null | head -1)
if [ -z "$L" ]; then row MISSING "database backup" "no *.dump.enc in $BK"
elif [ "$(age_h "$L")" -gt "$MAXH" ]; then row WARN "database backup" "newest is $(age_h "$L") h old (limit $MAXH h): $(basename "$L")"
else row OK "database backup" "$(basename "$L"), $(age_h "$L") h old"; fi

[ -s "$KEYF" ] && row OK "backup key file" "present on this machine; a copy must ALSO be kept elsewhere (cannot be checked from here)" || row MISSING "backup key file" "$KEYF"

if [ -s "$STAMP" ]; then
  at=$(date -d "$(cat "$STAMP")" +%s 2>/dev/null || echo 0); d=$(( ($(date +%s) - at) / 86400 ))
  [ "$at" -gt 0 ] && [ "$d" -le "$MAXD" ] && row OK "off-host copy" "last verified copy $d day(s) ago" || row WARN "off-host copy" "last verified copy is older than $MAXD days or unreadable"
else row MISSING "off-host copy" "never done (scripts/ops/offhost_copy.sh); losing the disk loses the backups"; fi

n=$(ls "$SEAL"/*.sealed 2>/dev/null | wc -l)
[ "$n" -gt 0 ] && row OK "sealed command keys" "$n sealed file(s) in $SEAL (names only; the HSM token and PIN are needed to open them)" || row MISSING "sealed command keys" "none in $SEAL"

[ -s "$ENVF" ] && row OK "platform settings (.env)" "present; included in the encrypted config bundle only if listed (offhost_copy.sh)" || row MISSING "platform settings (.env)" "$ENVF"
if [ -d "$ETC" ]; then row OK "/etc/ghostit" "$(find "$ETC" -type f 2>/dev/null | wc -l) file(s); make sure the ones a rebuild needs are in the config list"; else row WARN "/etc/ghostit" "folder not found"; fi

if command -v git >/dev/null 2>&1 && git -C "$REPO" rev-parse HEAD >/dev/null 2>&1; then
  dirty=$(git -C "$REPO" status --porcelain 2>/dev/null | grep -vc '^??' )
  [ "$dirty" -eq 0 ] && row OK "code version" "$(git -C "$REPO" rev-parse --short HEAD) on $(git -C "$REPO" rev-parse --abbrev-ref HEAD), no local edits to tracked files" || row WARN "code version" "$dirty tracked file(s) edited on this machine and not in git"
else row WARN "code version" "not a git checkout"; fi

if command -v docker >/dev/null 2>&1; then
  f=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' ghostit-gcrf 2>/dev/null | tr ',' '\n' | wc -l)
  [ "$f" -gt 1 ] && row OK "compose file list" "$f files recorded on the running containers (rebuild with exactly these)" || row WARN "compose file list" "could not read it from ghostit-gcrf"
fi

used=$(df -P "$HOME" | awk 'NR==2{gsub("%","",$5); print $5}')
[ "${used:-100}" -lt 85 ] && row OK "disk space" "${used}% used" || row WARN "disk space" "${used}% used"
echo
[ $bad -eq 0 ] && echo "rebuild readiness: nothing missing (warnings are things to fix, not blockers)" || echo "rebuild readiness: SOMETHING NEEDED FOR A REBUILD IS MISSING"
exit $bad
