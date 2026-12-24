#!/usr/bin/env bash
# Lists running ghostit containers that run as root. Exit 0 when none do, 1 otherwise.
# The base compose file keeps some services as root (they own host paths); the docker-compose.nonroot*.yml overlays move them
# to 1000:1000. Run this after a deploy; use it as a gate with:  scripts/check_nonroot.sh || exit 1
# Known exceptions (images that must start as root) go in scripts/nonroot-exceptions.list, one container name per line.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
EXC="$HERE/nonroot-exceptions.list"
bad=0
for c in $(docker ps --format '{{.Names}}' | grep '^ghostit-' | sort); do
  if [ -f "$EXC" ] && grep -qx "$c" "$EXC"; then continue; fi
  u=$(docker inspect -f '{{.Config.User}}' "$c" 2>/dev/null)
  uid=${u%%:*}
  case "$uid" in
    ""|0|root) echo "ROOT  $c (configured user: '${u:-none}')"; bad=1 ;;
    *) echo "ok    $c ($u)" ;;
  esac
done
[ "$bad" -eq 0 ] && echo "all running ghostit containers are non-root" || echo "some containers run as root: add the nonroot overlays or list a justified exception"
exit "$bad"
