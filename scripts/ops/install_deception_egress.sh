#!/usr/bin/env bash
# Run once as root on the platform host:  sudo scripts/ops/install_deception_egress.sh [install|remove|check]
# install: puts the egress filter for the deception network under systemd: applied at boot, then re-applied every minute.
# Without it the honeypot and canary containers can reach the internet and your other networks. Safe to run again.
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
UNIT=/etc/systemd/system
case "${1:-install}" in
  install)
    [ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
    chmod 755 "$REPO/deception/egress.sh"
    sed "s|^ExecStart=.*|ExecStart=/usr/bin/env GHOST_EGRESS_IF_PRESENT=1 $REPO/deception/egress.sh apply|" "$REPO/deception/ghostit-deception-egress.service" > "$UNIT/ghostit-deception-egress.service"
    cp "$REPO/deception/ghostit-deception-egress.timer" "$UNIT/ghostit-deception-egress.timer"
    systemctl daemon-reload
    systemctl enable --now ghostit-deception-egress.timer
    systemctl start ghostit-deception-egress.service || true
    echo "installed. Check with: sudo $0 check" ;;
  check)
    systemctl is-enabled ghostit-deception-egress.timer && "$REPO/deception/egress.sh" verify ;;
  remove)
    [ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
    systemctl disable --now ghostit-deception-egress.timer 2>/dev/null || true
    "$REPO/deception/egress.sh" remove || true
    rm -f "$UNIT/ghostit-deception-egress.service" "$UNIT/ghostit-deception-egress.timer"; systemctl daemon-reload ;;
  *) echo "usage: $0 install|check|remove"; exit 2 ;;
esac
