#!/usr/bin/env bash
# Restrict who can reach Ghost IT's published ports (gateway 9443, control plane 9444) from OUTSIDE the host.
# Docker publishes ports through NAT, so ufw does not apply; rules go in the DOCKER-USER chain, which Docker never flushes.
# Only traffic arriving on the external interface is matched; container-to-container traffic and the host itself are untouched.
#
#   firewall_published_ports.sh --iface ens33 --gateway-cidrs 10.20.0.0/16 --control-cidrs 10.20.5.0/24            (dry run: prints the rules)
#   ... --apply --rollback-in 120      add the rules, and remove them again after 120 s unless you run --confirm
#   firewall_published_ports.sh --confirm        keep the rules (cancels the automatic rollback)
#   firewall_published_ports.sh --revert         remove every rule this script added
#   firewall_published_ports.sh --install-unit ...same --iface/--*-cidrs...   re-apply at boot, after Docker starts
#
# Every rule carries the comment GHOSTIT-FW, so --revert removes exactly what this script created and nothing else.
set -euo pipefail
TAG=GHOSTIT-FW
ROLLBACK_UNIT=ghostit-fw-rollback
IFACE=""; GW=""; CT=""; MODE=dry; ROLL=0
die() { echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --iface) IFACE="${2:-}"; shift 2;;
    --gateway-cidrs) GW="${2:-}"; shift 2;;
    --control-cidrs) CT="${2:-}"; shift 2;;
    --apply) MODE=apply; shift;;
    --rollback-in) ROLL="${2:-}"; shift 2;;
    --confirm) MODE=confirm; shift;;
    --revert) MODE=revert; shift;;
    --install-unit) MODE=unit; shift;;
    -h|--help) sed -n '2,14p' "$0"; exit 0;;
    *) die "unknown argument: $1";;
  esac
done

valid_cidrs() {   # comma separated IPv4 CIDRs, nothing else
  local c; IFS=',' read -ra arr <<<"$1"
  [ "${#arr[@]}" -gt 0 ] || return 1
  local o
  for c in "${arr[@]}"; do
    [[ "$c" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
    IFS='.' read -ra oct <<<"${c%/*}"
    for o in "${oct[@]}"; do [ "$((10#$o))" -le 255 ] || return 1; done
  done
}
revert() {
  local r
  while read -r r; do
    [ -n "$r" ] && iptables ${r/-A/-D} 2>/dev/null || true
  done < <(iptables -S DOCKER-USER 2>/dev/null | grep -- "--comment $TAG" || true)
}
rules() {   # prints one iptables argument line per rule, in the order they must be appended
  local port c cidrs
  for port in 9443 9444; do
    [ "$port" = 9443 ] && cidrs="$GW" || cidrs="$CT"
    IFS=',' read -ra arr <<<"$cidrs"
    for c in "${arr[@]}"; do
      echo "-A DOCKER-USER -i $IFACE -p tcp -m conntrack --ctorigdstport $port -s $c -m comment --comment $TAG -j RETURN"
    done
    echo "-A DOCKER-USER -i $IFACE -p tcp -m conntrack --ctorigdstport $port -m comment --comment $TAG -j DROP"
  done
}
need_args() {
  [ -n "$IFACE" ] || die "--iface is required"
  [ -e "/sys/class/net/$IFACE" ] || die "no such interface: $IFACE"
  valid_cidrs "$GW" || die "--gateway-cidrs must be comma separated IPv4 CIDRs, e.g. 10.20.0.0/16"
  valid_cidrs "$CT" || die "--control-cidrs must be comma separated IPv4 CIDRs"
}

case "$MODE" in
  dry) need_args; echo "# dry run, nothing changed. Rules that --apply would add:"; rules;;
  apply)
    need_args; [ "$(id -u)" = 0 ] || die "run as root"
    iptables -S DOCKER-USER >/dev/null 2>&1 || die "no DOCKER-USER chain (is Docker running?)"
    revert                                            # idempotent: replace our own earlier rules, never stack them
    while read -r r; do iptables $r; done < <(rules)
    echo "applied:"; iptables -S DOCKER-USER | grep -- "--comment $TAG"
    if [ "$ROLL" -gt 0 ]; then
      systemd-run --quiet --unit "$ROLLBACK_UNIT" --on-active="$ROLL" "$(readlink -f "$0")" --revert
      echo "These rules will be REMOVED automatically in $ROLL s. Check that your agents still connect, then run: $0 --confirm"
    fi;;
  confirm) [ "$(id -u)" = 0 ] || die "run as root"; systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true; echo "kept: automatic rollback cancelled";;
  revert) [ "$(id -u)" = 0 ] || die "run as root"; revert; echo "removed all $TAG rules";;
  unit)
    need_args; [ "$(id -u)" = 0 ] || die "run as root"
    s="$(readlink -f "$0")"; [ -f /etc/ghostit/firewall.env ] || true
    cat >/etc/systemd/system/ghostit-fw.service <<UNIT
[Unit]
Description=Ghost IT published-port firewall (DOCKER-USER)
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$s --iface $IFACE --gateway-cidrs $GW --control-cidrs $CT --apply
ExecStop=$s --revert
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload; systemctl enable ghostit-fw.service; echo "installed; it applies at boot after Docker (not started now: use --apply --rollback-in for the first run)";;
esac
