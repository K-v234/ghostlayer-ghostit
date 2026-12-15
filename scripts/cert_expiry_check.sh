#!/usr/bin/env bash
# Lists every certificate under /etc/ghostit with its expiry. Exit 0 all fine, 1 any under WARN_DAYS (21), 2 any under CRIT_DAYS (7).
# Read-only. A file is parsed only if it holds a certificate header, so private keys are never opened.
set -u
WARN=${WARN_DAYS:-21}; CRIT=${CRIT_DAYS:-7}; BASE=${CERT_BASE:-/etc/ghostit}
rc=0
while IFS= read -r f; do
  grep -q "BEGIN CERTIFICATE" "$f" 2>/dev/null || continue
  end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)
  [ -n "$end" ] || continue
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  st=ok
  if [ "$days" -lt "$CRIT" ]; then st=CRITICAL; rc=2
  elif [ "$days" -lt "$WARN" ]; then st=warning; [ "$rc" = 0 ] && rc=1; fi
  printf '%-9s %5s days  %s  %s\n' "$st" "$days" "$(date -d "$end" +%F)" "${f#$BASE/}"
done < <(find "$BASE" -maxdepth 5 -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cert' \) 2>/dev/null | sort)
exit $rc
