#!/usr/bin/env bash
# Extra detection worker: same image, mounts, network, limits and command as the running ghostit-detection
# container (cloned from `docker inspect`, so it cannot drift), plus its own instance id, chain-state file,
# feature-vector log and the instance-aware detection/checkpoint.py.
# usage: scripts/detection_worker.sh up <id> | down <id> [--purge]      (id: lowercase letters and digits)
up() {
  docker inspect "$base" >/dev/null 2>&1 || { echo "base container $base not found"; return 1; }
  docker exec "$base" test -f /app/detection/checkpoint.py || { echo "unexpected layout in $base"; return 1; }
  docker rm -f "$name" >/dev/null 2>&1
  envf=$(mktemp) || return 1
  img=$(docker inspect "$base" --format '{{.Config.Image}}')
  net=$(docker inspect "$base" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | awk '{print $1}')
  mapfile -t LINES < <(BASE="$base" ID="$id" ENVF="$envf" python3 - <<'PY'
import json, os, subprocess
j = json.loads(subprocess.check_output(["docker", "inspect", os.environ["BASE"]]))[0]
c, h, i = j["Config"], j["HostConfig"], os.environ["ID"]
over = {"GHOST_INSTANCE_ID": i, "CHAIN_STATE_PATH": "/data/chain_state_%s.json" % i, "GHOST_FV_LOG": "/data/behavioral_vectors_%s.jsonl" % i}
env = [e for e in c["Env"] if e.split("=", 1)[0] not in over] + ["%s=%s" % kv for kv in over.items()]
with open(os.environ["ENVF"], "w") as f:
    f.write("\n".join(env) + "\n")
out = []
for cap in h.get("CapDrop") or []: out += ["--cap-drop", cap]
for cap in h.get("CapAdd") or []: out += ["--cap-add", cap]
if h.get("ReadonlyRootfs"): out += ["--read-only"]
for k, v in (h.get("Tmpfs") or {}).items(): out += ["--tmpfs", k + (":" + v if v else "")]
for s in h.get("SecurityOpt") or []: out += ["--security-opt", s]
if h.get("Memory"): out += ["--memory", str(h["Memory"])]
print("\n".join(out)); print("--CMD--"); print("\n".join(c["Cmd"]))
PY
)
  ARGS=(); CMDW=(); seen=0
  for l in "${LINES[@]}"; do
    if [ "$l" = "--CMD--" ]; then seen=1; continue; fi
    if [ $seen -eq 0 ]; then [ -n "$l" ] && ARGS+=("$l"); else CMDW+=("$l"); fi
  done
  docker run -d --name "$name" --network "$net" --volumes-from "$base" --env-file "$envf" -w /app "${ARGS[@]}" \
    -v "$root/detection/checkpoint.py:/app/detection/checkpoint.py:ro" "$img" "${CMDW[@]}" >/dev/null
  rc=$?
  rm -f "$envf"
  [ $rc -eq 0 ] && echo "worker $name started (instance id $id)" || echo "worker start failed rc=$rc"
  return $rc
}
down() {
  docker rm -f "$name" >/dev/null 2>&1 && echo "worker $name removed"
  docker exec "$base" sh -c "rm -f /data/chain_state_${id}.json /data/behavioral_vectors_${id}.jsonl*" 2>/dev/null
  if [ "$1" = "--purge" ]; then
    docker exec -i "${GHOST_PG_CONTAINER:-ghostlayer-ghostit-postgres-1}" psql -U ghostit -d ghostit -Atc "delete from detector_state where name like '${id}:%'" 2>&1 | head -2
  fi
}
main() {
  cmd="$1"; id="$2"
  case "$id" in ""|*[!a-z0-9]*) echo "usage: $0 up|down <id> [--purge]  (id: lowercase letters and digits)"; return 2;; esac
  base="${GHOST_WORKER_BASE:-ghostit-detection}"; name="${base}-${id}"
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  case "$cmd" in up) up ;; down) down "$3" ;; *) echo "usage: $0 up|down <id> [--purge]"; return 2 ;; esac
}
main "$@"
