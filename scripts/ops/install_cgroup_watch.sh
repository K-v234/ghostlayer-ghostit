#!/usr/bin/env bash
# Make the ignored-cgroup watcher run from a root-owned copy. Run with sudo from the repository root.
# The watcher runs as root; a root process must never execute a script in a user-writable folder (a normal user could edit it and gain root).
# This replaces the existing unit ghostit-cgroups.service (the old one is kept as .bak) so only ONE watcher runs. It restarts that unit.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
UNIT=/etc/systemd/system/ghostit-cgroups.service
install -d -o root -g root -m 0755 /opt/ghostit/scripts
install -o root -g root -m 0755 "$SRC/agent/tools/gen_ignored_cgroups.sh" /opt/ghostit/scripts/gen_ignored_cgroups.sh
[ -f "$UNIT" ] && [ ! -f "$UNIT.bak" ] && cp -p "$UNIT" "$UNIT.bak" && echo "old unit kept as $UNIT.bak"
install -o root -g root -m 0644 "$SRC/scripts/systemd/ghostit-cgroups.service" "$UNIT"
systemctl daemon-reload
systemctl enable ghostit-cgroups.service >/dev/null 2>&1 || true
systemctl restart ghostit-cgroups.service
sleep 2
systemctl is-active ghostit-cgroups.service
systemctl show -p ExecStart ghostit-cgroups.service | cut -c1-200
