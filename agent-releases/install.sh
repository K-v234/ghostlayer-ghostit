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
#           GHOSTIT_TELEGRAM_BOT_TOKEN + GHOSTIT_TELEGRAM_CHAT_ID: where the self-watch sends its alert (without them it logs at critical level only)
#           GHOST_ALLOW_UNSIGNED=1 (lab only)   GHOST_INSTALL_ROOT=/dir (staging, no systemctl)
set -euo pipefail

CMD="${1:-install}"
R="${GHOST_INSTALL_ROOT:-}"
APP=/opt/ghostit
CONF=/etc/ghostit/agent
UNIT=/etc/systemd/system/ghostit-agent.service
WATCH_UNIT=/etc/systemd/system/ghostit-agent-watch.service
BIN_NAME=ghostit-agent-linux-amd64
BPF_NAME=ghost_agent.bpf.o

log()  { echo "==> $*"; }
warn() { echo "WARNING: $*" >&2; }
die()  { echo "ERROR: $*" >&2; exit 1; }
sd()   { if [ -z "$R" ]; then systemctl "$@"; fi; }

if [ -z "$R" ] && [ "$(id -u)" -ne 0 ]; then die "run as root (sudo)"; fi

case "$CMD" in
  uninstall)
    sd disable --now ghostit-agent-watch.service 2>/dev/null || true
    sd disable --now ghostit-agent.service 2>/dev/null || true
    rm -f "$R$UNIT" "$R$WATCH_UNIT" "$R$APP/ghost-agent" "$R$APP/$BPF_NAME" "$R$APP/agent_watchdog.py"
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

# AG-05: independent self-watch. A separate process (not a thread of the agent) that alerts when the agent disappears and systemd
# does not bring it back. Needs python3; without it the agent is installed anyway and this is skipped with a warning.
# The script below is a copy of agent_watchdog.py in the repository; agent-releases/test_installer_watchdog.py fails if they differ.
if command -v python3 >/dev/null 2>&1 || [ -n "$R" ]; then
  log "installing the self-watch (separate process)"
  # BEGIN agent_watchdog.py
  cat > "$R$APP/agent_watchdog.py.tmp" <<'WATCHDOG_EOF'
#!/usr/bin/env python3
"""
Ghost IT -- Agent Self-Watch (C6 Layer 2, real implementation)
Genuinely, deliberately runs as an INDEPENDENT process, separate from
the main agent. If the main agent's own process is killed (by an
attacker with local privileges, for example), an eBPF program or any
other mechanism running INSIDE that same process would die with it --
this is a real, fundamental limitation that requires a genuinely
separate watcher to solve correctly.
"""
import os
import time
import subprocess

PID_FILE = "/var/run/ghost-agent.pid"
CHECK_INTERVAL_SEC = 15
REALERT_SEC = 600  # keep alerting this often while the agent stays down
TELEGRAM_BOT_TOKEN = os.environ.get("GHOSTIT_TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("GHOSTIT_TELEGRAM_CHAT_ID", "")


def send_telegram(text):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        # "<2>" makes systemd log the line at critical level, so it stands out in journalctl -p crit even without Telegram
        print("<2>[agent-watch] ALERT (Telegram not configured): " + text.replace("\n", " | "))
        return
    import json
    import urllib.request
    url = "https://api.telegram.org/bot" + TELEGRAM_BOT_TOKEN + "/sendMessage"
    payload = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
        print("[agent-watch] Alert sent")
    except Exception as e:
        print("[agent-watch] Failed to send alert: " + str(e))


def read_pid():
    try:
        with open(PID_FILE) as f:
            return int(f.read().strip())
    except Exception:
        return None


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def main():
    print("[agent-watch] Starting -- watching " + PID_FILE)
    last_known_pid = None
    last_alert_ts = None
    while True:
        time.sleep(CHECK_INTERVAL_SEC)
        pid = read_pid()
        if pid is None:
            continue
        if last_known_pid is None:
            last_known_pid = pid  # also check it below: the agent may already be dead when we start
        if pid_alive(pid):
            last_alert_ts = None  # healthy again, re-arm
        due = last_alert_ts is None or (time.time() - last_alert_ts) >= REALERT_SEC
        if due and not pid_alive(last_known_pid):
            # Real, deliberate distinction: check if systemd shows the
            # service as genuinely, cleanly stopped (an intentional
            # admin action) versus unexpectedly gone (a real tamper
            # signal) before alerting -- avoids false alarms on
            # legitimate maintenance restarts.
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", "ghostit-agent.service"],
                    capture_output=True, text=True, timeout=5
                )
                status = result.stdout.strip()
            except Exception:
                status = "unknown"
            if status == "active":
                print("[agent-watch] Agent PID changed but service is active -- normal restart")
            else:
                last_alert_ts = time.time()
                send_telegram(
                    "[ALERT] GHOST IT AGENT SELF-WATCH TRIGGERED\n"
                    "Agent process " + str(last_known_pid) + " disappeared and "
                    "the service is not reported active by systemd.\n"
                    "Possible tampering -- endpoint may be unprotected.\n"
                    "Check: sudo systemctl status ghostit-agent.service"
                )
        last_known_pid = pid


if __name__ == "__main__":
    main()
WATCHDOG_EOF
  # END agent_watchdog.py
  chmod 0755 "$R$APP/agent_watchdog.py.tmp" && mv -f "$R$APP/agent_watchdog.py.tmp" "$R$APP/agent_watchdog.py"
  cat > "$R$WATCH_UNIT.tmp" <<WATCH_EOF
[Unit]
Description=Ghost IT agent self-watch (independent of the agent process)
After=ghostit-agent.service

[Service]
Restart=always
RestartSec=5
NoNewPrivileges=yes
# without this Python buffers its output when it is not a terminal, and an alert line could sit unseen for a long time
Environment=PYTHONUNBUFFERED=1
${GHOSTIT_TELEGRAM_BOT_TOKEN:+Environment=GHOSTIT_TELEGRAM_BOT_TOKEN=$GHOSTIT_TELEGRAM_BOT_TOKEN
}${GHOSTIT_TELEGRAM_CHAT_ID:+Environment=GHOSTIT_TELEGRAM_CHAT_ID=$GHOSTIT_TELEGRAM_CHAT_ID
}ExecStart=/usr/bin/env python3 $APP/agent_watchdog.py

[Install]
WantedBy=multi-user.target
WATCH_EOF
  chmod 0600 "$R$WATCH_UNIT.tmp"   # the unit may hold the Telegram token
  mv -f "$R$WATCH_UNIT.tmp" "$R$WATCH_UNIT"
else
  warn "python3 not found: the separate self-watch was NOT installed (install python3 and run the installer again)"
fi

if [ -n "$R" ]; then
  log "staging install finished under $R (service not started)"
  exit 0
fi
systemctl daemon-reload
systemctl enable ghostit-agent.service
systemctl restart ghostit-agent.service || true
if [ -f "$WATCH_UNIT" ]; then systemctl enable ghostit-agent-watch.service && systemctl restart ghostit-agent-watch.service || warn "the self-watch did not start: journalctl -u ghostit-agent-watch.service"; fi
sleep 3
if systemctl is-active --quiet ghostit-agent.service; then
  log "Ghost IT agent is running; connected to $GHOST_GW_URL as $GHOST_CUSTOMER_ID/$GHOST_ENDPOINT_ID"
else
  echo "ERROR: the agent did not start. Logs: journalctl -u ghostit-agent.service -n 50" >&2
  exit 1
fi
