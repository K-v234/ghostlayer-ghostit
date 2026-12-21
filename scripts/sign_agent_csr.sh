#!/usr/bin/env bash
# Signs an endpoint's certificate signing request, for endpoints whose private key must never leave them (Windows).
# Only the PUBLIC KEY is taken from the request: the subject, the identity URI, the usage and the lifetime are set here, so a
# request can never ask for another identity. Nothing on this host is installed or revoked; see the steps printed at the end.
# Usage: sign_agent_csr.sh <tenant> <endpoint> <request.csr> [days=30] [out.crt]     env: CA_DIR (/etc/ghostit/secrets/pki)
# Run as the user that owns CA_DIR. The CA key is symlinked into a private temporary folder, never copied.
set -u
TENANT=${1:-}; ENDPOINT=${2:-}; CSR=${3:-}; DAYS=${4:-30}
CA=${CA_DIR:-/etc/ghostit/secrets/pki}
usage() { sed -n '2,7p' "$0"; exit 2; }
[[ "$TENANT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$ENDPOINT" =~ ^[A-Za-z0-9._-]{1,128}$ && "$DAYS" =~ ^[0-9]{1,3}$ ]] || usage
[ -n "$CSR" ] && [ "$DAYS" -ge 7 ] && [ "$DAYS" -le 90 ] || usage
NAME="${TENANT}__${ENDPOINT}"
OUT=${5:-./$NAME.renewed.crt}
URI="spiffe://ghostit.local/tenant/$TENANT/endpoint/$ENDPOINT"
ST=""
cleanup() { [ -n "$ST" ] && rm -rf "$ST"; return 0; }
trap cleanup EXIT
fail() { echo "ABORT: $*" >&2; exit 1; }
command -v openssl >/dev/null || fail "openssl missing"
[ -f "$CSR" ] && [ ! -L "$CSR" ] || fail "$CSR is not a regular file"
[ "$(stat -c %s "$CSR")" -le 4096 ] || fail "request is larger than 4 KB: not a normal request"
[ ! -e "$OUT" ] || fail "$OUT exists already; choose another output file"
for f in "$CA/ca.crt" "$CA/ca.key"; do [ -r "$f" ] || fail "cannot read $f (run as the CA owner)"; done
openssl req -in "$CSR" -noout -verify >/dev/null 2>&1 || fail "the request signature is invalid (the sender does not hold the key)"
openssl req -in "$CSR" -noout -pubkey 2>/dev/null | openssl pkey -pubin -noout -text 2>/dev/null | grep -q "prime256v1" || fail "the request key is not ECDSA P-256"
umask 077
ST=$(mktemp -d) || fail "mktemp"
ln -s "$CA/ca.crt" "$ST/ca.crt"; ln -s "$CA/ca.key" "$ST/ca.key"
openssl req -in "$CSR" -noout -pubkey > "$ST/pub.pem" 2>/dev/null
openssl x509 -req -in "$CSR" -subj "/CN=$ENDPOINT" -CA "$ST/ca.crt" -CAkey "$ST/ca.key" -CAcreateserial -days "$DAYS" -sha256 -out "$ST/new.crt" \
  -extfile <(printf "subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n" "$URI") >/dev/null 2>&1 \
  || fail "openssl could not sign the request"
C="$ST/new.crt"
openssl verify -CAfile "$CA/ca.crt" "$C" >/dev/null 2>&1 || fail "the new certificate does not verify against the CA"
[ "$(openssl x509 -in "$C" -noout -pubkey | sha256sum)" = "$(sha256sum < "$ST/pub.pem")" ] || fail "the certificate does not carry the key from the request"
openssl x509 -in "$C" -noout -ext subjectAltName 2>/dev/null | grep -qF "URI:$URI" || fail "identity URI missing"
[ "$(openssl x509 -in "$C" -noout -ext subjectAltName 2>/dev/null | grep -c 'URI:')" = 1 ] || fail "more than one identity in the certificate"
openssl x509 -in "$C" -noout -ext extendedKeyUsage 2>/dev/null | grep -q "TLS Web Client Authentication" || fail "client usage missing"
openssl x509 -in "$C" -noout -checkend $(( (DAYS - 1) * 86400 )) >/dev/null || fail "certificate is shorter than requested"
install -m 644 "$C" "$OUT" || fail "cannot write $OUT"
NEWSER=$(openssl x509 -in "$OUT" -noout -serial | cut -d= -f2); NEWEND=$(openssl x509 -in "$OUT" -noout -enddate | cut -d= -f2)
echo "signed: $OUT"
echo "  identity $URI"
echo "  serial   $NEWSER   expires $(date -d "$NEWEND" +%F)   ($DAYS days)"
echo "  sha256   $(openssl x509 -in "$OUT" -noout -fingerprint -sha256 | cut -d= -f2)   (compare this on the endpoint before installing)"
OLD="$CA/agents/$NAME.crt"
if [ -r "$OLD" ]; then
  echo "  the certificate currently issued for this endpoint: serial $(openssl x509 -in "$OLD" -noout -serial | cut -d= -f2)  (needed for revoke_agent_serial.sh)"
else
  echo "  no earlier certificate for $NAME in $CA/agents: look up the serial of the one the endpoint uses now"
fi
echo "next: copy $OUT to the endpoint and install it there (renew_cert.ps1 -Mode Install); only after that works run: revoke_agent_serial.sh $TENANT $ENDPOINT <old-serial> $OUT"
