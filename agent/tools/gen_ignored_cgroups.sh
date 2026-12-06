#!/usr/bin/env bash
# Writes the cgroup directories of Ghost IT's own containers (compose project label) to the list the agent reads
# (GHOST_IGNORE_CGROUPS_FILE). The agent re-reads it every 15 s, so new or restarted containers are picked up.
# GHOST_IGNORE_EXTRA_UNITS (default empty) adds system.slice/<unit> cgroups, e.g. "docker.service containerd.service" on a host
# that monitors its own container runtime (opt-in: those services' own events are then not recorded).
# Root-owned, mode 0644, replaced atomically; if Docker cannot be queried the previous list is kept.
#   sudo bash agent/tools/gen_ignored_cgroups.sh            one run
#   sudo bash agent/tools/gen_ignored_cgroups.sh --watch    every 10 s until stopped
set -u
PROJECT=${GHOST_STACK_PROJECT:-ghostlayer-ghostit}
OUT=${GHOST_IGNORE_CGROUPS_FILE:-/etc/ghostit/ignored_cgroups.list}
CG=${CGROUP_ROOT:-/sys/fs/cgroup}
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
mkdir -p "$(dirname "$OUT")"
gen() {
  local ids tmp id p
  ids=$(docker ps -q --no-trunc --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null) \
    || { echo "docker not reachable: keeping the previous list" >&2; return 0; }
  tmp=$(mktemp "$(dirname "$OUT")/.cg.XXXXXX") || return 1
  {
  for id in $ids; do
    for p in "$CG/system.slice/docker-$id.scope" "$CG/docker/$id"; do
      [ -d "$p" ] && { echo "$p"; break; }
    done
  done
  for u in ${GHOST_IGNORE_EXTRA_UNITS:-}; do
    [ -d "$CG/system.slice/$u" ] && echo "$CG/system.slice/$u"
  done
  } | sort > "$tmp"
  chmod 0644 "$tmp"; chown root:root "$tmp"; mv -f "$tmp" "$OUT"
}
gen || exit 1
[ "${1:-}" = "--watch" ] && while sleep 10; do gen; done
exit 0
