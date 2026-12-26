#!/usr/bin/env bash
# GIE lab capture, Linux. HARMLESS simulations only, confined to $WORK (default /tmp/ghostlab). No malware, nothing leaves this machine.
# Writes the operator's labelling log (capture.jsonl). Only the periods written here are ever labelled.
#   capture_linux.sh HOST_ID [--rounds N]      HOST_ID must equal the machine id the agent reports (e.g. vm-test)
set -euo pipefail
HOST="${1:?usage: capture_linux.sh HOST_ID [--rounds N]}"; shift || true
ROUNDS=3; [ "${1:-}" = "--rounds" ] && ROUNDS="${2:?}"
OUT="${GHOSTLAB_OUT:-$HOME/ghostlab_capture}"; WORK="${GHOSTLAB_WORK:-/tmp/ghostlab}"; OP="${GHOSTLAB_OPERATOR:-${USER:-operator}}"
mkdir -p "$OUT" "$WORK"; LOG="$OUT/capture.jsonl"; : >> "$LOG"
now() { date +%s.%N; }
mark() { printf '{"kind":"%s","host":"%s","platform":"linux","operator":"%s","pid":%s,"t":%s%s}\n' "$1" "$HOST" "$OP" "$$" "$(now)" "${2:-}" >> "$LOG"; }
period() {  # period SCENARIO RUN_ID FUNC DURATION
  mark run_start ",\"scenario_id\":\"$1\",\"run_id\":\"$2\""
  local end=$(( $(date +%s) + $4 )); while [ "$(date +%s)" -lt "$end" ]; do "$3" || true; done
  mark run_end ",\"scenario_id\":\"$1\",\"run_id\":\"$2\""
  sleep 45                                   # guard: effects trail the action; these seconds are never trusted
}
# ---- benign workloads (look like real work, including the loud ones) ----
b_dev_build()  { mkdir -p "$WORK/b"; for i in 1 2 3 4 5 6; do python3 -c "print('x'*5000)" > "$WORK/b/o$i.c"; gcc -x c -c "$WORK/b/o$i.c" -o "$WORK/b/o$i.o" 2>/dev/null || cc --version >/dev/null 2>&1 || true; done; ls -R "$WORK/b" >/dev/null; sleep 1; }
b_office_idle(){ date >/dev/null; sleep 4; ls /usr/bin | head -20 >/dev/null; }
b_backup_job() { mkdir -p "$WORK/src"; for i in $(seq 1 30); do head -c 20000 /dev/urandom > "$WORK/src/f$i.dat"; done; tar czf "$WORK/bk.tgz" -C "$WORK" src; rm -f "$WORK/bk.tgz"; sleep 2; }
b_admin_script(){ id >/dev/null; ps aux >/dev/null; df -h >/dev/null; systemctl list-units --no-pager >/dev/null 2>&1 || true; ss -tn >/dev/null; sleep 2; }
b_patching()   { apt-get -s upgrade >/dev/null 2>&1 || true; dpkg -l >/dev/null; sleep 2; }
# The privilege simulation calls setuid/setgid with the process's OWN ids (what the detector watches; changes no privilege), plus sudo/su attempts that fail without a password.
# ---- harmless simulations (names match model_pipeline/gie/scenarios_v1.json) ----
s_bulk_file_modify(){ mkdir -p "$WORK/victim"; for i in $(seq 1 40); do head -c 8000 /dev/urandom > "$WORK/victim/doc$i.docx"; mv "$WORK/victim/doc$i.docx" "$WORK/victim/doc$i.docx.locked"; done; rm -f "$WORK"/victim/*; sleep 1; }
s_beacon(){ python3 - <<'PY'
import socket, threading, time
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
threading.Thread(target=lambda: [srv.accept()[0].close() for _ in range(6)], daemon=True).start()
for _ in range(6):
    c = socket.socket(); c.connect(("127.0.0.1", port)); c.send(b"ping"); c.close(); time.sleep(1)
PY
}
s_auth_bruteforce(){ for i in 1 2 3 4 5 6 7 8; do ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no "ghostlab_nouser$i@127.0.0.1" true 2>/dev/null || true; done; sleep 1; }
s_priv_misuse(){ python3 -c "import os; os.setuid(os.getuid()); os.setgid(os.getgid())" 2>/dev/null || true; sudo -n -k true 2>/dev/null || true; sudo -n id >/dev/null 2>&1 || true; su -c true ghostlab_nouser </dev/null 2>/dev/null || true; sleep 2; }
s_lolbin_chain(){ bash -c 'python3 -c "import subprocess; subprocess.run([\"/bin/bash\",\"-c\",\"curl -s -m 2 http://127.0.0.1:9/ || true\"])"'; sleep 1; }

echo "capture log: $LOG  host=$HOST rounds=$ROUNDS (do not use this machine for anything else while it runs)"
mark baseline_start; sleep 180; mark baseline_end; sleep 45
for r in $(seq 1 "$ROUNDS"); do
  for pair in "benign_dev_build b_dev_build" "benign_office_idle b_office_idle" "benign_backup_job b_backup_job" "benign_admin_script b_admin_script" "benign_patching b_patching" \
              "sim_bulk_file_modify s_bulk_file_modify" "sim_beacon s_beacon" "sim_auth_bruteforce s_auth_bruteforce" "sim_priv_misuse s_priv_misuse" "sim_lolbin_chain s_lolbin_chain"; do
    set -- $pair; echo "round $r: $1"; period "$1" "$1#$HOST#r$r" "$2" 90
  done
done
rm -rf "$WORK"; echo "done. Next: export events for $HOST covering the capture period (docs/runbooks/lab-capture.md step 3)."
