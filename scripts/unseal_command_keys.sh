#!/usr/bin/env bash
# Unseals the GCRF command signing keys into RAM-only storage (tmpfs) after you type their passphrases.
# Then set GCRF_COMMAND_KEY_FILE / GCRF_COMMAND_MLDSA_HOST_FILE in .env to the printed paths and restart GCRF.
set -eu
cd "$(dirname "$0")/.."
S="${GHOST_KEYS_DIR:-$HOME/.ghostit-keys}"
D="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/ghostit"
mkdir -p -m 700 "$D"
python3 -m trust.cli unseal-file "$S/command2.key.sealed" "$D/command2.key"
python3 -m trust.cli unseal-file "$S/command2.key.mldsa.sealed" "$D/command2.key.mldsa"
echo "GCRF_COMMAND_KEY_FILE=$D/command2.key"
echo "GCRF_COMMAND_MLDSA_HOST_FILE=$D/command2.key.mldsa"
