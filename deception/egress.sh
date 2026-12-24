#!/usr/bin/env bash
# Blocks the deception network (ghostit-deception) from reaching anything outside itself: no internet, no other networks.
# Allowed: traffic inside the subnet (canary <-> broker) and replies to connections that came in (published port 8080).
# Idempotent; run as root:  deception/egress.sh apply | remove | status | verify
#   verify: exit 0 only if all three rules are in place (use it in monitoring); exit 1 otherwise.
#   apply (quiet mode, GHOST_EGRESS_IF_PRESENT=1, used by the timer): does nothing, exit 0, while the network does not exist yet.
# Installed and kept applied by scripts/ops/install_deception_egress.sh (a systemd timer re-applies it every minute, so a Docker restart cannot leave it open).
set -eu
NET=ghostit-deception
SUBNET=$(docker network inspect "$NET" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)
if [ -z "$SUBNET" ]; then
  if [ "${GHOST_EGRESS_IF_PRESENT:-0}" = 1 ] && [ "${1:-status}" = apply ]; then echo "network $NET not created yet; nothing to filter"; exit 0; fi
  echo "network $NET not found"; exit 1
fi
rule() { if ! iptables -C DOCKER-USER "$@" 2>/dev/null; then iptables -A DOCKER-USER "$@"; fi; }
case "${1:-status}" in
  apply)
    # keep our rules first: delete then insert in order at the top
    for r in "-s $SUBNET -j DROP" "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "-s $SUBNET -d $SUBNET -j ACCEPT"; do
      while iptables -C DOCKER-USER $r 2>/dev/null; do iptables -D DOCKER-USER $r; done
    done
    iptables -I DOCKER-USER 1 -s "$SUBNET" -j DROP
    iptables -I DOCKER-USER 1 -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -I DOCKER-USER 1 -s "$SUBNET" -d "$SUBNET" -j ACCEPT
    echo "egress rules applied for $SUBNET" ;;
  verify)
    ok=1
    for r in "-s $SUBNET -j DROP" "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "-s $SUBNET -d $SUBNET -j ACCEPT"; do
      iptables -C DOCKER-USER $r 2>/dev/null || { echo "MISSING: $r"; ok=0; }
    done
    [ $ok = 1 ] && echo "egress rules present for $SUBNET" || exit 1 ;;
  remove)
    for r in "-s $SUBNET -j DROP" "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "-s $SUBNET -d $SUBNET -j ACCEPT"; do
      while iptables -C DOCKER-USER $r 2>/dev/null; do iptables -D DOCKER-USER $r; done
    done; echo "removed" ;;
  *) iptables -S DOCKER-USER ;;
esac
