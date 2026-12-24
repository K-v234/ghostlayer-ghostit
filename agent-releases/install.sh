#!/usr/bin/env bash
# Ghost IT endpoint agent installer.
#   sudo ./install.sh [install|uninstall]
#
# Release (one of):
#   GHOST_RELEASE_DIR=/path         folder holding the release files
#   GHOST_RELEASE_URL=https://...   base URL holding the same files (https only)
#   files: ghostit-agent-linux-amd64  ghost_agent.bpf.o  SHA256SUMS  SHA256SUMS.cosign.bundle
# Enrollment (issued on the CA host with scripts/pki.sh agent):
#   GHOST_ENROLL_DIR=/path  with ca.crt, <customer>__<endpoint>.crt, <customer>__<endpoint>.key,
#                           command_trust.json, command_trust.anchor.json (+ command_trust.json.trust.sig)
# Required: GHOST_CUSTOMER_ID GHOST_ENDPOINT_ID GHOST_GW_URL GHOST_CONTROL_URL
# Optional: GHOST_GW_DOMAIN (default: host of GHOST_GW_URL)
#           GHOST_CONTROL_DOMAIN (certificate name of the control service; default: the agent falls back to GHOST_GW_DOMAIN)
#           GHOST_ISOLATION_ALLOW=ip[/prefix],...  extra addresses that stay reachable while the machine is network-isolated
#                           (for example the admin's SSH jump host). The control service and gateway are always kept open.
#           GHOST_COSIGN_IDENTITY_REGEXP (default: this repository's workflows)
#           GHOST_ALLOW_UNSIGNED=1 (lab only)   GHOST_INSTALL_ROOT=/dir (staging, no systemctl)
set -euo pipefail

CMD="${1:-install}"
R="${GHOST_INSTALL_ROOT:-}"
APP=/opt/ghostit
CONF=/etc/ghostit/agent
UNIT=/etc/systemd/system/ghostit-agent.service
BIN_NAME=ghostit-agent-linux-amd64
BPF_NAME=ghost_agent.bpf.o

log()  { echo "==> $*"; }
warn() { echo "WARNING: $*" >&2; }
die()  { echo "ERROR: $*" >&2; exit 1; }
sd()   { if [ -z "$R" ]; then systemctl "$@"; fi; }

if [ -z "$R" ] && [ "$(id -u)" -ne 0 ]; then die "run as root (sudo)"; fi

case "$CMD" in
  uninstall)
    sd disable --now ghostit-agent.service 2>/dev/null || true
    rm -f "$R$UNIT" "$R$APP/ghost-agent" "$R$APP/$BPF_NAME"
    sd daemon-reload
    log "service and program files removed; kept $CONF (certificates, trust) and /var/lib/ghostit (outbox)"
    exit 0 ;;
  install) ;;
  *) die "usage: $0 [install|uninstall]" ;;
esac

[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported (found $(uname -m))"
[ -e /sys/kernel/btf/vmlinux ] || warn "/sys/kernel/btf/vmlinux not found: the kernel may lack BTF"

NAME_RE='^[A-Za-z0-9._-]{1,128}$'
URL_RE='^https://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?$'
for v in GHOST_CUSTOMER_ID GHOST_ENDPOINT_ID GHOST_GW_URL GHOST_CONTROL_URL; do
  [ -n "${!v:-}" ] || die "$v is required"
done
[[ "$GHOST_CUSTOMER_ID" =~ $NAME_RE ]] || die "GHOST_CUSTOMER_ID has characters that are not allowed"
[[ "$GHOST_ENDPOINT_ID" =~ $NAME_RE ]] || die "GHOST_ENDPOINT_ID has characters that are not allowed"
[[ "$GHOST_GW_URL" =~ $URL_RE ]] || die "GHOST_GW_URL must be an https:// URL"
[[ "$GHOST_CONTROL_URL" =~ $URL_RE ]] || die "GHOST_CONTROL_URL must be an https:// URL"
GW_HOST="${GHOST_GW_URL#https://}"; GW_HOST="${GW_HOST%%[:/]*}"
GW_DOMAIN="${GHOST_GW_DOMAIN:-$GW_HOST}"
[[ "$GW_DOMAIN" =~ $NAME_RE ]] || die "GHOST_GW_DOMAIN has characters that are not allowed"
CTL_DOMAIN="${GHOST_CONTROL_DOMAIN:-}"
if [ -n "$CTL_DOMAIN" ]; then
  [[ "$CTL_DOMAIN" =~ $NAME_RE ]] || die "GHOST_CONTROL_DOMAIN has characters that are not allowed"
fi
ALLOW="${GHOST_ISOLATION_ALLOW:-}"; ALLOW="${ALLOW// /}"
ALLOW_LINE=""
if [ -n "$ALLOW" ]; then
  IFS=, read -ra _al <<< "$ALLOW"
  for a in "${_al[@]}"; do
    [[ "$a" =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]] || die "GHOST_ISOLATION_ALLOW has an entry that is not an ip or ip/prefix: $a"
  done
  ALLOW_LINE="Environment=GHOST_ISOLATION_ALLOW=$ALLOW"
fi
command -v sha256sum >/dev/null || die "sha256sum is required"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

log "fetching the release"
if [ -n "${GHOST_RELEASE_DIR:-}" ]; then
  for f in "$BIN_NAME" "$BPF_NAME" SHA256SUMS; do
    [ -f "$GHOST_RELEASE_DIR/$f" ] || die "missing $GHOST_RELEASE_DIR/$f"
    cp "$GHOST_RELEASE_DIR/$f" "$WORK/$f"
  done
  [ ! -f "$GHOST_RELEASE_DIR/SHA256SUMS.cosign.bundle" ] || cp "$GHOST_RELEASE_DIR/SHA256SUMS.cosign.bundle" "$WORK/"
elif [ -n "${GHOST_RELEASE_URL:-}" ]; then
  [[ "$GHOST_RELEASE_URL" =~ $URL_RE ]] || die "GHOST_RELEASE_URL must be an https:// URL"
  command -v curl >/dev/null || die "curl is required"
  for f in "$BIN_NAME" "$BPF_NAME" SHA256SUMS; do
    curl -fsS --proto '=https' --tlsv1.2 --max-time 300 -o "$WORK/$f" "${GHOST_RELEASE_URL%/}/$f" || die "download failed: $f"
  done
  curl -fsS --proto '=https' --tlsv1.2 --max-time 60 -o "$WORK/SHA256SUMS.cosign.bundle" "${GHOST_RELEASE_URL%/}/SHA256SUMS.cosign.bundle" 2>/dev/null || rm -f "$WORK/SHA256SUMS.cosign.bundle"
else
  die "set GHOST_RELEASE_DIR or GHOST_RELEASE_URL"
fi

log "verifying the release"
if [ -f "$WORK/SHA256SUMS.cosign.bundle" ] && command -v cosign >/dev/null; then
  cosign verify-blob --bundle "$WORK/SHA256SUMS.cosign.bundle" \
    --certificate-identity-regexp "${GHOST_COSIGN_IDENTITY_REGEXP:-^https://github\.com/K-v234/ghostlayer-ghostit/\.github/workflows/release\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$}" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$WORK/SHA256SUMS" >/dev/null 2>&1 || die "the signature on SHA256SUMS is not valid"
  log "signature on SHA256SUMS verified"
elif [ "${GHOST_ALLOW_UNSIGNED:-0}" = 1 ]; then
  warn "release signature NOT verified (GHOST_ALLOW_UNSIGNED=1): lab use only"
else
  die "cannot verify the release signature (needs cosign and SHA256SUMS.cosign.bundle)"
fi
n="$(grep -cE " \*?($BIN_NAME|$BPF_NAME)\$" "$WORK/SHA256SUMS" || true)"
[ "$n" = 2 ] || die "SHA256SUMS must list both $BIN_NAME and $BPF_NAME"
( cd "$WORK" && grep -E " \*?($BIN_NAME|$BPF_NAME)\$" SHA256SUMS | sha256sum -c --quiet - ) || die "hash mismatch: refusing to install"
log "hashes match"

E="${GHOST_ENROLL_DIR:-}"
[ -d "$E" ] || die "set GHOST_ENROLL_DIR to the folder with the certificate and trust files"
CERT="$E/${GHOST_CUSTOMER_ID}__${GHOST_ENDPOINT_ID}.crt"
KEY="$E/${GHOST_CUSTOMER_ID}__${GHOST_ENDPOINT_ID}.key"
for f in "$E/ca.crt" "$CERT" "$KEY" "$E/command_trust.json" "$E/command_trust.anchor.json"; do
  [ -s "$f" ] || die "missing $f"
done
if command -v openssl >/dev/null; then
  openssl verify -CAfile "$E/ca.crt" "$CERT" >/dev/null 2>&1 || die "the certificate was not issued by this ca.crt, or it has expired"
  [ "$(openssl x509 -in "$CERT" -noout -pubkey | sha256sum)" = "$(openssl pkey -in "$KEY" -pubout | sha256sum)" ] || die "the certificate and the key do not belong together"
  openssl x509 -in "$CERT" -noout -checkend 604800 >/dev/null || warn "the certificate expires within 7 days"
  log "certificate $(openssl x509 -in "$CERT" -noout -enddate)"
else
  if [ "${GHOST_ALLOW_UNCHECKED_CERT:-0}" = 1 ]; then
    warn "openssl not found: the certificate was NOT checked (GHOST_ALLOW_UNCHECKED_CERT=1: lab use only)"
  else
    die "openssl is required to check the enrollment certificate and key (install it, or set GHOST_ALLOW_UNCHECKED_CERT=1 for lab use only)"
  fi
fi

log "installing files"
install -d -m 0755 "$R$APP" "$R/etc/ghostit"
install -d -m 0750 "$R$CONF"
install -m 0755 "$WORK/$BIN_NAME" "$R$APP/ghost-agent.new" && mv -f "$R$APP/ghost-agent.new" "$R$APP/ghost-agent"
install -m 0644 "$WORK/$BPF_NAME" "$R$APP/$BPF_NAME.new" && mv -f "$R$APP/$BPF_NAME.new" "$R$APP/$BPF_NAME"
install -m 0644 "$E/ca.crt" "$R$CONF/ca.crt"
install -m 0644 "$CERT" "$R$CONF/agent.crt"
install -m 0600 "$KEY" "$R$CONF/agent.key"
install -m 0644 "$E/command_trust.json" "$R$CONF/command_trust.json"
install -m 0644 "$E/command_trust.anchor.json" "$R$CONF/command_trust.anchor.json"
if [ -f "$E/command_trust.json.trust.sig" ]; then install -m 0644 "$E/command_trust.json.trust.sig" "$R$CONF/command_trust.json.trust.sig"; fi

log "writing the service"
install -d -m 0755 "$R/etc/systemd/system"
cat > "$R$UNIT.tmp" <<UNIT_EOF
[Unit]
Description=Ghost IT endpoint agent (eBPF)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=all
WatchdogSec=150
TimeoutStartSec=90
Restart=always
RestartSec=1
LimitMEMLOCK=infinity
NoNewPrivileges=yes
StateDirectory=ghostit
Environment=GHOST_TRANSPORT=grpc
Environment=GHOST_BPF_OBJ=$APP/$BPF_NAME
Environment=GHOST_GW_URL=$GHOST_GW_URL
Environment=GHOST_GW_DOMAIN=$GW_DOMAIN
Environment=GHOST_GW_CA=$CONF/ca.crt
Environment=GHOST_GW_CERT=$CONF/agent.crt
Environment=GHOST_GW_KEY=$CONF/agent.key
Environment=GHOST_OUTBOX_DIR=/var/lib/ghostit/agent-outbox
Environment=GHOST_CONTROL_URL=$GHOST_CONTROL_URL
${CTL_DOMAIN:+Environment=GHOST_CONTROL_DOMAIN=$CTL_DOMAIN
}Environment=GHOST_COMMAND_TRUST=$CONF/command_trust.json
Environment=GHOST_COMMAND_TRUST_ANCHOR=$CONF/command_trust.anchor.json
Environment=GHOST_CONTROL_STATE_DIR=/var/lib/ghostit/agent-control-state
${ALLOW_LINE:+$ALLOW_LINE
}Environment=GHOST_CUSTOMER_ID=$GHOST_CUSTOMER_ID
Environment=MALLOC_ARENA_MAX=2
Environment=GHOST_RATE_LIMIT_PER_PID=1000
Environment=RUST_LOG=info
ExecStart=$APP/ghost-agent

[Install]
WantedBy=multi-user.target
UNIT_EOF
mv -f "$R$UNIT.tmp" "$R$UNIT"

if [ -n "$R" ]; then
  log "staging install finished under $R (service not started)"
  exit 0
fi
systemctl daemon-reload
systemctl enable ghostit-agent.service
systemctl restart ghostit-agent.service || true
sleep 3
if systemctl is-active --quiet ghostit-agent.service; then
  log "Ghost IT agent is running; connected to $GHOST_GW_URL as $GHOST_CUSTOMER_ID/$GHOST_ENDPOINT_ID"
else
  echo "ERROR: the agent did not start. Logs: journalctl -u ghostit-agent.service -n 50" >&2
  exit 1
fi
