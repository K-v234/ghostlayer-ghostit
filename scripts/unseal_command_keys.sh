#!/usr/bin/env bash
# Unseals the GCRF command signing keys into RAM-only storage (tmpfs).
# With a PKCS#11 token (~/.ghostit-hsm) you type the token USER PIN once; without one you type the two key passphrases.
# Then set GCRF_COMMAND_KEY_FILE / GCRF_COMMAND_MLDSA_HOST_FILE in .env to the printed paths and recreate GCRF.
set -eu
cd "$(dirname "$0")/.."
S="${GHOST_KEYS_DIR:-$HOME/.ghostit-keys}"
D="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/ghostit"
H="${GHOST_HSM_DIR:-$HOME/.ghostit-hsm}"
mkdir -p -m 700 "$D"
[ "$(stat -c %U "$D")" = "$(id -un)" ] || sudo chown "$(id -un):$(id -gn)" "$D"   # Docker creates it as root when a bind source is missing after a reboot
for n in command2.key command2.key.mldsa; do
  # Docker creates a directory when a bind-mounted file is missing at container start (after a reboot): clear it
  [ -d "$D/$n" ] && sudo rmdir "$D/$n"
  rm -f "$D/$n"
done
if [ -f "$S/command2.key.hsm.sealed" ] && [ -f "$H/softhsm2.conf" ]; then
  PY="$H/venv/bin/python"
  export SOFTHSM2_CONF="$H/softhsm2.conf"
  export GHOST_TRUST_HSM_MODULE="${GHOST_TRUST_HSM_MODULE:-$(find /usr/lib -name libsofthsm2.so 2>/dev/null | head -n 1)}"
  export GHOST_TRUST_HSM_TOKEN="${GHOST_TRUST_HSM_TOKEN:-ghost-trust}"
  export GHOST_TRUST_HSM_PIN_FILE="$D/hsm.pin"
  trap 'rm -f "$D/hsm.pin"' EXIT
  read -rsp "token USER PIN: " PIN; echo
  ( umask 077; printf '%s' "$PIN" > "$D/hsm.pin" ); unset PIN
  "$PY" -m trust.cli unseal-file "$S/command2.key.hsm.sealed" "$D/command2.key"
  "$PY" -m trust.cli unseal-file "$S/command2.key.mldsa.hsm.sealed" "$D/command2.key.mldsa"
else
  python3 -m trust.cli unseal-file "$S/command2.key.sealed" "$D/command2.key"
  python3 -m trust.cli unseal-file "$S/command2.key.mldsa.sealed" "$D/command2.key.mldsa"
fi
echo "GCRF_COMMAND_KEY_FILE=$D/command2.key"
echo "GCRF_COMMAND_MLDSA_HOST_FILE=$D/command2.key.mldsa"
