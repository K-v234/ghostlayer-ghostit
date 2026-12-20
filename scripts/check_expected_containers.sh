#!/usr/bin/env bash
# Read-only. Compares the running containers with the expected list (default /etc/ghostit/expected-containers.list).
# Exit 0 when every running container is listed and every listed container runs; 1 otherwise. Run it after adding a service.
LIST=${EXPECTED_LIST:-/etc/ghostit/expected-containers.list}
[ -r "$LIST" ] || { echo "cannot read $LIST"; exit 2; }
docker info >/dev/null 2>&1 || { echo "docker is not reachable"; exit 2; }
want=$(grep -vE '^[[:space:]]*(#|$)' "$LIST" | awk '{print $1}' | sort -u)
have=$(docker ps --format '{{.Names}}' | sort -u)
rc=0
for n in $have; do echo "$want" | grep -qx "$n" || { echo "running but NOT monitored: $n"; rc=1; }; done
for n in $want; do echo "$have" | grep -qx "$n" || { echo "listed but NOT running: $n"; rc=1; }; done
[ $rc = 0 ] && echo "ok: $(echo "$want" | wc -l) containers listed, all running, none unlisted"
exit $rc
