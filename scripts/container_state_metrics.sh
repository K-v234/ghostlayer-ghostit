#!/usr/bin/env bash
# Writes Prometheus metrics about the containers listed in EXPECTED_LIST (one name per line) for the exporter text file reader:
#   ghostit_container_up{name}         1 = running, not paused and not restarting, 0 = stopped, missing or restart-looping
#   ghostit_container_unhealthy{name}  1 = Docker health check reports unhealthy
#   ghostit_container_restarts{name}   Docker restart count (automatic restarts only)
#   ghostit_container_state_timestamp_seconds   time of this check
# Read-only towards Docker. Exits without writing if Docker cannot be reached, so the stale-check alert fires instead of false "down" alerts.
set -u
LIST=${EXPECTED_LIST:-/etc/ghostit/expected-containers.list}
OUT=${PROM_FILE:-/etc/ghostit/metrics/containers.prom}
[ -r "$LIST" ] || exit 1
docker info >/dev/null 2>&1 || exit 1
names=$(grep -vE '^[[:space:]]*(#|$)' "$LIST" | awk '{print $1}' | tr -c 'A-Za-z0-9_.\n-' '_')
declare -A RUN RST HEALTH RC PZ=()
while IFS='|' read -r n run rst h rc pz; do
  n=${n#/}; RUN[$n]=$run; RST[$n]=$rst; HEALTH[$n]=$h; RC[$n]=$rc; PZ[$n]=$pz
done < <(docker inspect -f '{{.Name}}|{{.State.Running}}|{{.State.Restarting}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}|{{.State.Paused}}' $names 2>/dev/null)
{
  printf '# HELP ghostit_container_up 1 if the container runs and is not restarting\n# TYPE ghostit_container_up gauge\n'
  for n in $names; do
    up=0; [ "${RUN[$n]:-false}" = true ] && [ "${RST[$n]:-false}" = false ] && [ "${PZ[$n]:-false}" = false ] && up=1
    printf 'ghostit_container_up{name="%s"} %s\n' "$n" "$up"
  done
  printf '# HELP ghostit_container_unhealthy 1 if the Docker health check says unhealthy\n# TYPE ghostit_container_unhealthy gauge\n'
  for n in $names; do
    u=0; [ "${HEALTH[$n]:-none}" = unhealthy ] && u=1
    printf 'ghostit_container_unhealthy{name="%s"} %s\n' "$n" "$u"
  done
  printf '# HELP ghostit_container_restarts Docker restart count\n# TYPE ghostit_container_restarts gauge\n'
  for n in $names; do printf 'ghostit_container_restarts{name="%s"} %s\n' "$n" "${RC[$n]:-0}"; done
  printf '# HELP ghostit_container_state_timestamp_seconds Unix time of the last container state check\n# TYPE ghostit_container_state_timestamp_seconds gauge\nghostit_container_state_timestamp_seconds %s\n' "$(date +%s)"
} > "$OUT.tmp" && mv -f "$OUT.tmp" "$OUT" && chmod 644 "$OUT"
