#!/usr/bin/env bash
# Install the ignored-cgroup watcher as a root-owned script plus a systemd unit. Run with sudo from the repository root.
# It does NOT start or enable anything; the last line says how. Run again after the script changes.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
install -d -o root -g root -m 0755 /opt/ghostit/scripts
install -o root -g root -m 0755 "$SRC/agent/tools/gen_ignored_cgroups.sh" /opt/ghostit/scripts/gen_ignored_cgroups.sh
install -o root -g root -m 0644 "$SRC/scripts/systemd/ghostit-cgroup-watch.service" /etc/systemd/system/ghostit-cgroup-watch.service
systemctl daemon-reload
echo "installed. Stop any hand-started watcher first: sudo pkill -f 'gen_ignored_cgroups.sh --watch'"
echo "then: sudo systemctl enable --now ghostit-cgroup-watch.service && systemctl status ghostit-cgroup-watch.service --no-pager"
