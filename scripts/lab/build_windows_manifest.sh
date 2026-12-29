#!/bin/sh
# Rewrites WINDOWS_MANIFEST.sha256: the SHA-256 of every Windows lab script, relative to scripts/lab. Run after changing any of them (CI checks it is current).
cd "$(dirname "$0")" || exit 1
{ ls capture_windows.ps1 baseline_windows.ps1 fetch_lab_scripts.ps1 send_logs.ps1; ls windows_workloads/*; } | sort | xargs sha256sum | sed 's/  / /;s/ / /' | awk '{print $1"  "$2}' > WINDOWS_MANIFEST.sha256
cat WINDOWS_MANIFEST.sha256
