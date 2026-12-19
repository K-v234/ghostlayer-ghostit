#!/usr/bin/env bash
# Lists every certificate under /etc/ghostit with its expiry. Exit 0 all fine, 1 any under WARN_DAYS (21), 2 any under CRIT_DAYS (7).
# Read-only. A file is parsed only if it holds a certificate header, so private keys are never opened.
# PROM_FILE=/path.prom also writes Prometheus metrics (ghostit_cert_expiry_days{name,auto}, ghostit_cert_check_timestamp_seconds);
# auto="1" marks certificates the renewal timer handles (entries of RENEW_LIST), so alerts can treat manual ones differently.
set -u
WARN=${WARN_DAYS:-21}; CRIT=${CRIT_DAYS:-7}; BASE=${CERT_BASE:-/etc/ghostit}
CA=${CA_DIR:-$BASE/secrets/pki}; LIST=${RENEW_LIST:-/etc/ghostit/cert-renew.list}
declare -A AUTO=()
if [ -r "$LIST" ]; then
  while read -r t e _; do
    case "$t" in
      ''|'#'*) continue;;
      gateway) AUTO["${CA#$BASE/}/gateway.crt"]=1;;
      fl) f_=${FL_DIR:-$BASE/secrets/fl}; AUTO["${f_#$BASE/}/server.crt"]=1;;
      *) [ -n "${e:-}" ] && AUTO["${CA#$BASE/}/agents/${t}__${e}.crt"]=1;;
    esac
  done < "$LIST"
fi
rc=0; rows=()
while IFS= read -r f; do
  grep -q "BEGIN CERTIFICATE" "$f" 2>/dev/null || continue
  end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)
  [ -n "$end" ] || continue
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  name=${f#$BASE/}
  st=ok
  if [ "$days" -lt "$CRIT" ]; then st=CRITICAL; rc=2
  elif [ "$days" -lt "$WARN" ]; then st=warning; [ "$rc" = 0 ] && rc=1; fi
  printf '%-9s %5s days  %s  %s\n' "$st" "$days" "$(date -d "$end" +%F)" "$name"
  rows+=("$name $days ${AUTO[$name]:-0}")
done < <(find "$BASE" -maxdepth 5 -type f \( -name '*.crt' -o -name '*.pem' -o -name '*.cert' \) 2>/dev/null | sort)
if [ -n "${PROM_FILE:-}" ]; then
  {
    printf '# HELP ghostit_cert_expiry_days Days until a certificate under %s expires (auto=1: renewed by the timer)\n# TYPE ghostit_cert_expiry_days gauge\n' "$BASE"
    for r in "${rows[@]}"; do
      set -- $r; n=$(printf '%s' "$1" | tr -c 'A-Za-z0-9_./-' '_')
      printf 'ghostit_cert_expiry_days{name="%s",auto="%s"} %s\n' "$n" "$3" "$2"
    done
    printf '# HELP ghostit_cert_check_timestamp_seconds Unix time of the last certificate check\n# TYPE ghostit_cert_check_timestamp_seconds gauge\nghostit_cert_check_timestamp_seconds %s\n' "$(date +%s)"
  } > "$PROM_FILE.tmp" 2>/dev/null && mv -f "$PROM_FILE.tmp" "$PROM_FILE" && chmod 644 "$PROM_FILE" || echo "note: could not write $PROM_FILE"
fi
exit $rc
