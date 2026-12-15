#!/usr/bin/env bash
# Renews the gateway certificate (line "gateway [tenant]", below RENEW_GATEWAY_BELOW_DAYS=21) and the agent certificates listed in RENEW_LIST (lines "<tenant> <endpoint>", endpoints that run on THIS host) when fewer than
# RENEW_BELOW_DAYS (10) remain, with rotate_agent_cert.sh, then runs the expiry check over every certificate.
# Exit 0 fine, 1 a renewal failed or a certificate is within WARN_DAYS, 2 one is within CRIT_DAYS.
set -u
LIST=${RENEW_LIST:-/etc/ghostit/cert-renew.list}; BELOW=${RENEW_BELOW_DAYS:-10}; CA=${CA_DIR:-/etc/ghostit/secrets/pki}
GW_BELOW=${RENEW_GATEWAY_BELOW_DAYS:-21}
HERE=$(cd "$(dirname "$0")" && pwd)
rc=0
if [ -r "$LIST" ]; then
  while read -r t e _; do
    case "$t" in ''|'#'*) continue;; esac
    if [ "$t" = gateway ]; then          # line "gateway [tenant for the flow check]": the gateway/control server certificate
      gcrt="$CA/gateway.crt"
      if [ ! -r "$gcrt" ]; then echo "gateway: certificate file missing"; rc=1; continue; fi
      gend=$(openssl x509 -in "$gcrt" -noout -enddate | cut -d= -f2)
      gdays=$(( ( $(date -d "$gend" +%s) - $(date +%s) ) / 86400 ))
      if [ "$gdays" -ge "$GW_BELOW" ]; then echo "gateway: $gdays days left, not due (renews below $GW_BELOW)"; continue; fi
      echo "gateway: $gdays days left, renewing"
      "$HERE/rotate_gateway_cert.sh" "${e:-customer-test-001}" || { echo "gateway: RENEWAL FAILED"; rc=1; }
      continue
    fi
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
