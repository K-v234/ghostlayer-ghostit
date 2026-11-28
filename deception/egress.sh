#!/usr/bin/env bash
# Blocks the deception network (ghostit-deception) from reaching anything outside itself: no internet, no other networks.
# Allowed: traffic inside the subnet (canary <-> broker) and replies to connections that came in (published port 8080).
# Idempotent; run as root:  deception/egress.sh apply | remove | status
set -eu
NET=ghostit-deception
SUBNET=$(docker network inspect "$NET" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')
[ -n "$SUBNET" ] || { echo "network $NET not found"; exit 1; }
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
  remove)
    for r in "-s $SUBNET -j DROP" "-s $SUBNET -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" "-s $SUBNET -d $SUBNET -j ACCEPT"; do
      while iptables -C DOCKER-USER $r 2>/dev/null; do iptables -D DOCKER-USER $r; done
    done; echo "removed" ;;
  *) iptables -S DOCKER-USER ;;
esac
