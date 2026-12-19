#!/bin/bash
# Idempotent: creates the broker users (random passwords kept in <passdir>/<user>.pass, mode 600; never printed) and their
# least-privilege ACLs. Usage: scripts/kafka_provision.sh <broker container> <password dir>
set -u
C=${1:?broker container}; PD=${2:?password dir}
umask 077; mkdir -p "$PD"
USERS="rpadmin svc-metrics svc-gateway svc-detection svc-storage svc-archive svc-archive-raw svc-enricher svc-gcrf svc-deception svc-deception-relay svc-ransom"
for u in $USERS; do [ -s "$PD/$u.pass" ] || openssl rand -hex 16 > "$PD/$u.pass"; done
for u in $USERS; do
  tr -d '\n' < "$PD/$u.pass" | docker exec -i -e U="$u" -e RPK_USER=rpadmin -e RPK_PASS="$(cat "$PD/rpadmin.pass")" -e RPK_SASL_MECHANISM=SCRAM-SHA-256 "$C" sh -c 'timeout 60 rpk security user create "$U" -p "$(cat)" --mechanism SCRAM-SHA-256 -X admin.hosts=localhost:9644' >/dev/null 2>&1
done
AP=$(cat "$PD/rpadmin.pass")
ADM() { docker exec -i -e RPK_BROKERS=redpanda:9094 -e RPK_USER=rpadmin -e RPK_PASS="$AP" -e RPK_SASL_MECHANISM=SCRAM-SHA-256 "$C" timeout 60 rpk -X tls.enabled=true -X tls.ca=/etc/redpanda/certs/ca.crt "$@" </dev/null; }
E=ghost.events.v2; EC=ghost.events.critical.v2; A=ghost.alerts.v1
S=ghost.events.supplemental.v1
FAILS=0
acl() { ADM security acl create --allow-principal "User:$1" "${@:2}" >/dev/null 2>&1 || { echo "ACL FAILED: $*"; FAILS=$((FAILS+1)); }; }
acl svc-gateway    --operation write,describe --topic $E,$EC
acl svc-detection  --operation read,describe  --topic $E,$EC
acl svc-detection  --operation read,describe  --group ghost-detection-v1 --resource-pattern-type prefixed
acl svc-detection  --operation write,describe --topic $A
acl svc-detection  --operation read,describe  --topic $A
acl svc-detection  --operation idempotent_write --cluster
acl svc-ransom     --operation read,describe  --topic $E,$EC
acl svc-ransom     --operation read,describe  --group ghost-ransom-v1 --resource-pattern-type prefixed
acl svc-ransom     --operation write,describe --topic $A
acl svc-ransom     --operation idempotent_write --cluster
acl svc-storage    --operation read,describe  --topic $E,$EC,$A
acl svc-storage    --operation read,describe  --group ghost-store-v1 --resource-pattern-type prefixed
acl svc-storage    --operation read,describe  --group ghost-alerts-store-v1 --resource-pattern-type prefixed
acl svc-archive    --operation read,describe  --topic $A
acl svc-archive    --operation read,describe  --group ghost-archive-v1-alerts
acl svc-archive-raw --operation read,describe --topic $E,$EC
acl svc-archive-raw --operation read,describe --group ghost-archive-v1-raw
acl svc-archive-raw --operation describe      --group ghost-store-v1 --resource-pattern-type prefixed
acl svc-enricher   --operation read,describe  --topic $A
acl svc-enricher   --operation read,describe  --group ghost-enrich --resource-pattern-type prefixed
acl svc-gcrf       --operation describe       --topic ghost. --resource-pattern-type prefixed
acl svc-gcrf       --operation describe       --group ghost- --resource-pattern-type prefixed
acl svc-gcrf       --operation read,describe  --group gcrf-probe-readonly
acl svc-gcrf       --operation describe       --cluster
# deception isolation (docs/DECEPTION_ISOLATION.md): the honeypot/canary account writes only to its own topic; the relay is the only
# writer of those alerts into ghost.alerts.v1 and stamps them with the one tenant the deployment serves. During the first rollout run
# with GHOST_REVOKE_DECEPTION_ALERTS=0 so the old right is removed only after the relay is running.
D=ghost.alerts.deception.v1
ADM topic create "$D" -p 1 -r 1 -c retention.ms=604800000 >/dev/null 2>&1
ADM topic describe "$D" >/dev/null 2>&1 || { echo "TOPIC MISSING: $D"; FAILS=$((FAILS+1)); }
acl svc-deception  --operation write,describe --topic $D
acl svc-deception  --operation idempotent_write --cluster
acl svc-deception-relay --operation read,describe  --topic $D
acl svc-deception-relay --operation read,describe  --group ghost-deception-relay-v1
acl svc-deception-relay --operation write,describe --topic $A
acl svc-deception-relay --operation idempotent_write --cluster
if [ "${GHOST_REVOKE_DECEPTION_ALERTS:-1}" = 1 ]; then
  ADM security acl delete --allow-principal User:svc-deception --operation write --topic $A --resource-pattern-type literal --no-confirm >/dev/null 2>&1
  ADM security acl delete --allow-principal User:svc-deception --operation describe --topic $A --resource-pattern-type literal --no-confirm >/dev/null 2>&1
  ADM security acl list 2>/dev/null | grep -E 'User:svc-deception[[:space:]]' | grep -q "$A" && { echo "ACL STILL PRESENT: svc-deception on $A"; FAILS=$((FAILS+1)); }
fi
# file opens under /tmp and /dev/shm for the detection supplemental reader (replaces the TCP forward into the old pipeline)
ADM topic create "$S" -p 1 -r 1 -c retention.ms=86400000 >/dev/null 2>&1
ADM topic describe "$S" >/dev/null 2>&1 || { echo "TOPIC MISSING: $S"; FAILS=$((FAILS+1)); }
acl svc-storage    --operation write,describe --topic $S
acl svc-storage    --operation idempotent_write --cluster
acl svc-detection  --operation read,describe  --topic $S
echo "provisioned: $(echo $USERS | wc -w) users, ACL failures: $FAILS"
exit $FAILS
