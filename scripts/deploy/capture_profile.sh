#!/bin/bash
# Read-only. Run on the platform VM: prints the compose file list the running stack was deployed with (from the container labels) as a
# profile snippet for deploy/profiles.yml, so a profile is captured, not remembered. Changes nothing.
set -u
c=${1:-ghostit-gateway}
cfg=$(docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.config_files" }}' "$c" 2>/dev/null) || { echo "container $c not found" >&2; exit 1; }
[ -n "$cfg" ] || { echo "no compose label on $c" >&2; exit 1; }
echo "    compose_files:"
echo "$cfg" | tr ',' '\n' | sed 's#.*/##' | sed 's/^/      - /'
echo "# containers running now (for expected-containers.list comparison):" >&2
docker ps --format '{{.Names}}' | sort >&2
