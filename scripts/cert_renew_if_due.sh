#!/usr/bin/env bash
# Renews the agent certificates listed in RENEW_LIST (lines "<tenant> <endpoint>", endpoints that run on THIS host) when fewer than
# RENEW_BELOW_DAYS (10) remain, with rotate_agent_cert.sh, then runs the expiry check over every certificate.
# Exit 0 fine, 1 a renewal failed or a certificate is within WARN_DAYS, 2 one is within CRIT_DAYS.
set -u
LIST=${RENEW_LIST:-/etc/ghostit/cert-renew.list}; BELOW=${RENEW_BELOW_DAYS:-10}; CA=${CA_DIR:-/etc/ghostit/secrets/pki}
HERE=$(cd "$(dirname "$0")" && pwd)
rc=0
if [ -r "$LIST" ]; then
  while read -r t e _; do
    case "$t" in ''|'#'*) continue;; esac
    crt="$CA/agents/${t}__${e}.crt"
    if [ ! -r "$crt" ]; then echo "$t/$e: certificate file missing"; rc=1; continue; fi
    end=$(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2)
    days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
    if [ "$days" -ge "$BELOW" ]; then echo "$t/$e: $days days left, not due (renews below $BELOW)"; continue; fi
    echo "$t/$e: $days days left, renewing"
    "$HERE/rotate_agent_cert.sh" "$t" "$e" 30 || { echo "$t/$e: RENEWAL FAILED"; rc=1; }
  done < "$LIST"
else
  echo "no renewal list at $LIST"
fi
"$HERE/cert_expiry_check.sh"; c=$?
[ "$c" -gt "$rc" ] && rc=$c
exit $rc
