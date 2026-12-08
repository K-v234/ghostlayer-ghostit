#!/usr/bin/env bash
# Regression check for LP#2170225: a syscall-tracepoint BPF probe must run on EVERY CPU, not only CPU 0.
# Needs the agent running and the stack up. Pins RUNS marker execs on each online CPU, then counts the stored exec rows.
# Exit 0 = every exec was stored (>=95%), 1 = coverage gap, 2 = cannot check.
set -u
RUNS=${RUNS:-20}
CH() { docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 -q "$1" 2>&1; }
N=$(nproc)
T=$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')
cp /bin/true "/tmp/zz_cpu_$T" || exit 2
for c in $(seq 0 $((N-1))); do
  taskset -c "$c" bash -c "for i in \$(seq 1 $RUNS); do /tmp/zz_cpu_$T; done"
done
sleep 20
rm -f "/tmp/zz_cpu_$T"
GOT=$(CH "SELECT count() FROM ghost_events WHERE received_dt >= now() - INTERVAL 6 MINUTE AND type='exec' AND file LIKE '%zz_cpu_$T%'")
case "$GOT" in ''|*[!0-9]*) echo "cannot read stored count: $GOT"; exit 2;; esac
WANT=$((N*RUNS))
echo "cpus=$N runs/cpu=$RUNS expected=$WANT stored_exec=$GOT"
[ $((GOT*100)) -ge $((WANT*95)) ] && { echo "PASS"; exit 0; }
echo "FAIL: exec events missing; check kernel (LP#2170225) and that the per-CPU tracepoint counters are opened"; exit 1
