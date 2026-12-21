#!/usr/bin/env bash
# Patches the Debian packages of our running images with a thin layer (docker/patch/Dockerfile.os-patch-apt: apt-get upgrade, original user restored),
# proves nothing else changed, scans the result (must be 0 critical / 0 high), swaps every container that runs the image, and rolls back a failed swap.
# Usage: scripts/patch_images_os.sh <image-repo> [<image-repo> ...]      e.g. ghostlayer-ghostit-canary   (images must run as :latest)
# Gates per image: same entrypoint/command/ports/env/user, identical application files, identical entrypoint binary, identical Python packages, clean scan.
# A failed gate skips that image; a failed swap rolls back and stops the run. Rollback tag per image: <repo>:pre-<stamp>.
# Needs: command keys unsealed (/run/user/<uid>/ghostit/command2.key*), the repo .env (GHOST_CH_PASSWORD), docker, the trivy image and cache in ~/tr/trivy-cache.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT" || exit 1
STAMP=os$(date +%y%m%d%H%M)
KD=/run/user/$(id -u)/ghostit
SCAN=${SCAN_DIR:-$HOME/tr/scan}; CACHE=${TRIVY_CACHE:-$HOME/tr/trivy-cache}
[ -s "$KD/command2.key" ] || { echo "ABORT: command keys not unsealed"; exit 1; }
set -a; . ./.env; set +a
mkdir -p "$SCAN"
R=()

dcs() {
  local CN=$1; shift
  local CF WD PJ ARGS="" f
  CF=$(docker inspect "$CN" --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
  WD=$(docker inspect "$CN" --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}')
  PJ=$(docker inspect "$CN" --format '{{index .Config.Labels "com.docker.compose.project"}}')
  for f in $(echo "$CF" | tr ',' ' '); do [ -f "$f" ] && ARGS="$ARGS -f $f"; done
  ( cd "$WD" && export GCRF_COMMAND_KEY_FILE="$KD/command2.key" GCRF_COMMAND_MLDSA_HOST_FILE="$KD/command2.key.mldsa" && docker compose -p "$PJ" $ARGS "$@" ) 2>&1 | grep -v -i 'level=warning'
  return ${PIPESTATUS[0]}
}
flowing() {
  local i n a
  for i in $(seq 1 24); do
    n=$(docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 60 SECOND" </dev/null 2>/dev/null)
    a=$(systemctl is-active ghostit-agent)
    [ "${n:-0}" -gt 0 ] 2>/dev/null && [ "$a" = active ] && { echo "  events flowing ($n in 60 s), agent $a (after $((i*5)) s)"; return 0; }
    sleep 5
  done
  echo "  events NOT flowing (events=${n:-?} agent=$a)"; return 1
}
settle() {   # container: running, healthy if it has a check, no restarts
  local cn=$1 i s h
  for i in $(seq 1 24); do
    s=$(docker inspect -f '{{.State.Status}}' "$cn" 2>/dev/null)
    h=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cn" 2>/dev/null)
    if [ "$s" = running ] && { [ "$h" = none ] || [ "$h" = healthy ]; }; then sleep 8; [ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$cn")" = "running 0" ] && { echo "  $cn: running, health=$h, restarts 0"; return 0; }; fi
    sleep 5
  done
  echo "  $cn: NOT settled (status=$s health=$h)"; return 1
}
hashes() { docker run --rm --network none --entrypoint sh "$1" -c 'find . -type f ! -name "*.pyc" ! -path "*/__pycache__/*" -print0 | sort -z | xargs -0 sha256sum' </dev/null 2>/dev/null; }
binhash() { case "$2" in /*) docker run --rm --network none --entrypoint sha256sum "$1" "$2" </dev/null 2>/dev/null | cut -d' ' -f1;; *) docker run --rm --network none --entrypoint sh "$1" -c 'sha256sum "$(command -v "$0")"' "$2" </dev/null 2>/dev/null | cut -d' ' -f1;; esac; }
cfg() { docker image inspect -f '{{json .Config.Entrypoint}}{{json .Config.Cmd}}{{json .Config.ExposedPorts}}{{json .Config.WorkingDir}}{{json .Config.Env}}{{json .Config.Healthcheck}}' "$1"; }
norm() { [ -z "$1" ] && echo root || echo "$1"; }

patch_one() {
  local REPO=$1 OLDID NEWID U EP H1 H2 cn svc A B P1 P2 NC NH WD
  local -a CT
  echo "=== $REPO"
  OLDID=$(docker image inspect -f '{{.Id}}' "$REPO:latest" 2>/dev/null) || { echo "  SKIP: no $REPO:latest"; R+=("$REPO|skipped: no image"); return 0; }
  mapfile -t CT < <(docker ps --format '{{.Names}}|{{.Image}}' </dev/null | awk -F'|' -v r="$REPO" '$2==r || $2==r":latest" {print $1}')
  [ "${#CT[@]}" -gt 0 ] || { echo "  SKIP: no running container uses it"; R+=("$REPO|skipped: not running"); return 0; }
  for cn in "${CT[@]}"; do [ "$(docker inspect -f '{{.Image}}' "$cn")" = "$OLDID" ] || { echo "  SKIP: $cn is not on the current :latest"; R+=("$REPO|skipped: $cn not on :latest"); return 0; }; done
  echo "  containers: ${CT[*]}"
  U=$(docker image inspect -f '{{.Config.User}}' "$OLDID")
  docker tag "$OLDID" "$REPO:pre-$STAMP"
  DOCKER_BUILDKIT=0 docker build --pull=false -q -f docker/patch/Dockerfile.os-patch-apt --build-arg BASE="$REPO:pre-$STAMP" --build-arg ORIGUSER="$U" -t "$REPO:$STAMP" docker/patch </dev/null >/tmp/patch_img.build 2>&1 || { echo "  BUILD FAILED"; tail -3 /tmp/patch_img.build | cut -c1-160; R+=("$REPO|build failed"); return 0; }
  NEWID=$(docker image inspect -f '{{.Id}}' "$REPO:$STAMP")
  [ -n "$NEWID" ] && [ "$NEWID" != "$OLDID" ] || { echo "  BUILD produced no new image"; R+=("$REPO|build produced nothing"); return 0; }
  # gates
  if [ "$(cfg "$OLDID")" != "$(cfg "$NEWID")" ] || [ "$(norm "$U")" != "$(norm "$(docker image inspect -f '{{.Config.User}}' "$NEWID")")" ]; then echo "  GATE FAIL: image config differs"; R+=("$REPO|gate failed: config"); return 0; fi
  echo "  gate ok: entrypoint, command, ports, environment, user unchanged"
  WD=$(docker image inspect -f '{{.Config.WorkingDir}}' "$OLDID")
  if [ -n "$WD" ] && [ "$WD" != / ]; then
    A=$(hashes "$OLDID"); B=$(hashes "$NEWID")
    if [ -z "$A" ]; then echo "  note: application files not hashable (no shell); relying on the binary check"
    elif [ "$A" = "$B" ]; then echo "  gate ok: $(echo "$A" | wc -l) application files identical"
    else echo "  GATE FAIL: application files differ"; R+=("$REPO|gate failed: files"); return 0; fi
  fi
  EP=$(docker image inspect -f '{{if .Config.Entrypoint}}{{index .Config.Entrypoint 0}}{{else}}{{index .Config.Cmd 0}}{{end}}' "$OLDID")
  H1=$(binhash "$OLDID" "$EP"); H2=$(binhash "$NEWID" "$EP")
  if [ -n "$H1" ] && [ "$H1" = "$H2" ]; then echo "  gate ok: $EP identical (${H1:0:12})"; else echo "  GATE FAIL: cannot prove $EP identical ('${H1:0:12}' vs '${H2:0:12}')"; R+=("$REPO|gate failed: binary"); return 0; fi
  P1=$(docker run --rm --network none --entrypoint python "$OLDID" -m pip list --format=freeze </dev/null 2>/dev/null | sort)
  if [ -n "$P1" ]; then
    P2=$(docker run --rm --network none --entrypoint python "$NEWID" -m pip list --format=freeze </dev/null 2>/dev/null | sort)
    if [ "$P1" = "$P2" ]; then echo "  gate ok: $(echo "$P1" | wc -l) python packages identical"; else echo "  GATE FAIL: python packages differ"; R+=("$REPO|gate failed: packages"); return 0; fi
  else echo "  note: no python in the image"; fi
  docker save "$NEWID" -o "$SCAN/$STAMP.tar" </dev/null || { echo "  GATE FAIL: could not save image for the scan"; R+=("$REPO|gate failed: save"); return 0; }
  timeout 900 docker run --rm --network host --user "$(id -u):$(id -g)" -e TRIVY_CACHE_DIR=/cache -v "$CACHE:/cache" -v "$SCAN:/scan" "${TRIVY_IMAGE:-aquasec/trivy:latest}" \
    image --input /scan/$STAMP.tar --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --quiet --format json --output /scan/$STAMP.json </dev/null 2>&1 | grep -E 'FATAL' | cut -c1-160 | tail -1
  rm -f "$SCAN/$STAMP.tar"
  read -r NC NH < <(python3 -c '
import json, sys
r = json.load(open(sys.argv[1])); c = h = 0
for x in r.get("Results") or []:
    for v in x.get("Vulnerabilities") or []:
        c += v["Severity"] == "CRITICAL"; h += v["Severity"] == "HIGH"
print(c, h)' "$SCAN/$STAMP.json" 2>/dev/null) || { echo "  GATE FAIL: scan unreadable"; R+=("$REPO|gate failed: scan unreadable"); return 0; }
  if [ "$NC" = 0 ] && [ "$NH" = 0 ]; then echo "  gate ok: scan 0 critical, 0 high"; else echo "  GATE FAIL: scan critical $NC high $NH"; R+=("$REPO|gate failed: scan $NC/$NH"); return 0; fi
  # swap
  docker tag "$NEWID" "$REPO:latest"
  local bad=0
  for cn in "${CT[@]}"; do
    svc=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$cn")
    dcs "$cn" config -q || { echo "  compose config invalid for $cn"; bad=1; break; }
    dcs "$cn" up -d --no-deps --no-build --pull never --force-recreate "$svc" >/tmp/patch_img.up 2>&1 || { echo "  recreate failed for $cn"; bad=1; break; }
    settle "$cn" || { bad=1; break; }
  done
  [ "$bad" = 0 ] && flowing || bad=1
  if [ "$bad" = 1 ]; then
    echo "  CHECKS FAILED: rolling back $REPO"
    docker tag "$OLDID" "$REPO:latest"
    for cn in "${CT[@]}"; do svc=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$cn"); dcs "$cn" up -d --no-deps --no-build --pull never --force-recreate "$svc" >/dev/null 2>&1; settle "$cn"; done
    flowing
    R+=("$REPO|SWAP FAILED, rolled back")
    return 3
  fi
  R+=("$REPO|patched (rollback tag $REPO:pre-$STAMP)")
  return 0
}

for repo in "$@"; do
  patch_one "$repo"; rc=$?
  [ "$rc" = 3 ] && { echo "STOPPING after a failed swap"; break; }
done
echo
echo "===== summary ====="
for r in "${R[@]}"; do echo "  ${r%%|*}  ->  ${r#*|}"; done
echo "containers: $(docker ps -q | wc -l)   unhealthy: $(docker ps -f health=unhealthy -q | wc -l)"
echo "waiting 60 s for consumer groups to rejoin"; sleep 60
G=$(curl -s --get --data-urlencode 'query=count(redpanda_kafka_consumer_group_consumers < 1) or vector(0)' http://127.0.0.1:9090/api/v1/query | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "?")' 2>/dev/null)
echo "consumer groups without members: $G"
echo "gcrf actions enabled (must be false): $(docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED 2>/dev/null)"
flowing
