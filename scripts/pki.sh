#!/usr/bin/env bash
# Ghost IT PKI helper (openssl, ECDSA P-256). Keep the output directory OUTSIDE the repo.
#   pki.sh init    <dir>
#   pki.sh gateway <dir> <dns-or-ip>...        server certificate (90 days)
#   pki.sh broker  <dir> <dns-or-ip>...        Kafka broker TLS certificate (365 days); move broker.key out of <dir>
#   pki.sh fl      <dir> <dns-or-ip>...        federation service server certificate (90 days)
#   pki.sh agent   <dir> <tenant> <endpoint> [days]   client certificate (default 30 days)
set -euo pipefail
cmd="${1:-}"; dir="${2:-}"
usage() { sed -n '2,6p' "$0"; exit 2; }
[ -n "$cmd" ] && [ -n "$dir" ] || usage
umask 077
valid() { [[ "$1" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "invalid name: $1" >&2; exit 2; }; }

case "$cmd" in
  init)
    mkdir -p "$dir"
    [ ! -e "$dir/ca.key" ] || { echo "CA already exists in $dir" >&2; exit 1; }
    openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key"
    openssl req -x509 -new -key "$dir/ca.key" -sha256 -days 3650 -subj "/CN=Ghost IT Root CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$dir/ca.crt"
    echo "CA created: $dir/ca.crt"
    ;;
  gateway)
    shift 2; [ "$#" -ge 1 ] || usage
    san=""
    for n in "$@"; do
      if [[ "$n" =~ ^[0-9.]+$ || "$n" == *:* ]]; then san+="IP:$n,"; else san+="DNS:$n,"; fi
    done
    san="${san%,}"
    openssl ecparam -name prime256v1 -genkey -noout -out "$dir/gateway.key"
    openssl req -new -key "$dir/gateway.key" -subj "/CN=ghost-gateway" -out "$dir/gateway.csr"
    openssl x509 -req -in "$dir/gateway.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days 90 -sha256 -out "$dir/gateway.crt" \
      -extfile <(printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$san") 2>/dev/null
    rm -f "$dir/gateway.csr"
    echo "gateway certificate: $dir/gateway.crt (SAN: $san)"
    ;;
  broker)
    shift 2; [ "$#" -ge 1 ] || usage
    san=""
    for n in "$@"; do
      if [[ "$n" =~ ^[0-9.]+$ || "$n" == *:* ]]; then san+="IP:$n,"; else san+="DNS:$n,"; fi
    done
    san="${san%,}"
    openssl ecparam -name prime256v1 -genkey -noout -out "$dir/broker.key"
    openssl req -new -key "$dir/broker.key" -subj "/CN=ghost-broker" -out "$dir/broker.csr"
    openssl x509 -req -in "$dir/broker.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days 365 -sha256 -out "$dir/broker.crt" \
      -extfile <(printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$san")
    rm -f "$dir/broker.csr"
    echo "broker certificate: $dir/broker.crt (SAN: $san, 365 days)"
    ;;
  fl)
    # Federation service server certificate (90 days, CN ghostit-fl); output fl-server.crt / fl-server.key
    shift 2; [ "$#" -ge 1 ] || usage
    san=""
    for n in "$@"; do
      if [[ "$n" =~ ^[0-9.]+$ || "$n" == *:* ]]; then san+="IP:$n,"; else san+="DNS:$n,"; fi
    done
    san="${san%,}"
    openssl ecparam -name prime256v1 -genkey -noout -out "$dir/fl-server.key"
    openssl req -new -key "$dir/fl-server.key" -subj "/CN=ghostit-fl" -out "$dir/fl-server.csr"
    openssl x509 -req -in "$dir/fl-server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days 90 -sha256 -out "$dir/fl-server.crt" \
      -extfile <(printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$san") 2>/dev/null
    rm -f "$dir/fl-server.csr"
    echo "federation certificate: $dir/fl-server.crt (SAN: $san, 90 days)"
    ;;
  agent)
    tenant="${3:-}"; endpoint="${4:-}"; days="${5:-30}"
    [ -n "$tenant" ] && [ -n "$endpoint" ] || usage
    valid "$tenant"; valid "$endpoint"
    mkdir -p "$dir/agents"
    base="$dir/agents/${tenant}__${endpoint}"
    uri="spiffe://ghostit.local/tenant/${tenant}/endpoint/${endpoint}"
    openssl ecparam -name prime256v1 -genkey -noout -out "$base.key"
    openssl req -new -key "$base.key" -subj "/CN=${endpoint}" -out "$base.csr"
    openssl x509 -req -in "$base.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days "$days" -sha256 -out "$base.crt" \
      -extfile <(printf "subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" "$uri") 2>/dev/null
    rm -f "$base.csr"
    echo "agent certificate: $base.crt (identity $uri, $days days)"
    ;;
  *) usage ;;
esac
