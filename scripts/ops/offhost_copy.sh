#!/usr/bin/env bash
# Copy the encrypted backups to a place OFF this machine, and prove the copy is intact.
#   offhost_copy.sh --target user@host:/path/ghostit      (rsync over ssh)
#   offhost_copy.sh --target /mnt/usb/ghostit             (a mounted disk or share)
#   ... --apply            do it (without it: prints what would be copied, changes nothing)
#   ... --config-list FILE names of extra files (one per line) to put in the encrypted config bundle (default: .env of the repo)
# What goes off the machine:
#   * the newest GHOST_OFFHOST_KEEP (default 8) Postgres dumps from ~/ghostit-backups  (already AES-256 encrypted by backup_postgres.sh)
#   * ghostit-config-<date>.tar.enc: the files in the config list, tarred and encrypted the same way. Nothing leaves in plain text.
# What never goes with them: the backup key file (~/.ghostit-backup.key). Keep that one somewhere else (a password manager), or the copies cannot be read.
# After copying, every file is checked by SHA-256 on the far side; the script exits 1 if one differs.
set -u
DEST="${GHOST_BACKUP_DIR:-$HOME/ghostit-backups}"; KEYF="${GHOST_BACKUP_KEY:-$HOME/.ghostit-backup.key}"; KEEP="${GHOST_OFFHOST_KEEP:-8}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET=""; APPLY=0; LIST=""
die() { echo "error: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2;;
    --apply) APPLY=1; shift;;
    --config-list) LIST="${2:-}"; shift 2;;
    -h|--help) sed -n 2,14p "$0"; exit 0;;
    *) die "unknown option $1";;
  esac
done
[ -n "$TARGET" ] || die "--target is required"
[ -d "$DEST" ] || die "no backup folder $DEST"
[ -s "$KEYF" ] || die "backup key file $KEYF is missing: run scripts/backup_postgres.sh first"
case "$TARGET" in "$DEST"|"$DEST"/*|"$HOME"|"$HOME"/) die "the target is on this machine's own backup/home folder, which is not off-host";; esac
remote=0; case "$TARGET" in *:*) [[ "$TARGET" == /* ]] || remote=1;; esac
# the newest dumps
mapfile -t DUMPS < <(ls -t "$DEST"/*.dump.enc 2>/dev/null | head -n "$KEEP")
[ ${#DUMPS[@]} -gt 0 ] || die "no *.dump.enc backups in $DEST"
# the config list
if [ -z "$LIST" ]; then CFG=("$REPO/.env"); else mapfile -t CFG < <(grep -v '^\s*\(#\|$\)' "$LIST"); fi
present=(); for f in "${CFG[@]}"; do if [ -f "$f" ]; then present+=("$f"); else echo "note: $f does not exist, not included"; fi; done
echo "target:  $TARGET$([ $remote = 1 ] && echo ' (ssh)' )"
echo "dumps:   ${#DUMPS[@]} (newest: $(basename "${DUMPS[0]}"))"
echo "config:  ${#present[@]} file(s) in the encrypted bundle (names only):"; for f in "${present[@]}"; do echo "         $f"; done
[ $APPLY = 1 ] || { echo "dry run: nothing copied. Add --apply."; exit 0; }
umask 077
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
STAMP="$(date +%Y%m%d-%H%M%S)"; BUNDLE="$T/ghostit-config-$STAMP.tar.enc"
if [ ${#present[@]} -gt 0 ]; then
  tar -C / -cf - "${present[@]/#\//}" 2>/dev/null | openssl enc -aes-256-cbc -pbkdf2 -pass file:"$KEYF" > "$BUNDLE" || die "could not build the config bundle"
fi
FILES=("${DUMPS[@]}"); [ -s "$BUNDLE" ] && FILES+=("$BUNDLE")
( cd / && for f in "${FILES[@]}"; do sha256sum "$f"; done ) | sed "s#  .*/#  #" > "$T/SHA256SUMS"
if [ $remote = 1 ]; then
  host="${TARGET%%:*}"; rpath="${TARGET#*:}"
  ssh -o BatchMode=yes "$host" "mkdir -p '$rpath'" || die "cannot reach $host"
  rsync -q -e "ssh -o BatchMode=yes" --ignore-existing "${FILES[@]}" "$host:$rpath/" || die "rsync failed"
  rsync -q -e "ssh -o BatchMode=yes" "$T/SHA256SUMS" "$host:$rpath/SHA256SUMS.$STAMP" || die "rsync failed"
  out="$(ssh -o BatchMode=yes "$host" "cd '$rpath' && sha256sum -c 'SHA256SUMS.$STAMP' 2>&1")"; rc=$?
else
  mkdir -p "$TARGET" || die "cannot create $TARGET"
  for f in "${FILES[@]}"; do [ -e "$TARGET/$(basename "$f")" ] || cp "$f" "$TARGET/"; done
  cp "$T/SHA256SUMS" "$TARGET/SHA256SUMS.$STAMP"
  out="$(cd "$TARGET" && sha256sum -c "SHA256SUMS.$STAMP" 2>&1)"; rc=$?
fi
echo "$out" | sed 's/^/  /'
if [ $rc -ne 0 ]; then echo "OFF-HOST COPY FAILED: at least one file differs on the far side" >&2; exit 1; fi
echo "off-host copy ok: ${#FILES[@]} file(s) verified by SHA-256 at $TARGET"
date -Is > "${GHOST_OFFHOST_STAMP:-$HOME/.ghostit-offhost-last}"   # read by rebuild_readiness.sh
