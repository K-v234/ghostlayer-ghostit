#!/usr/bin/env bash
# Acceptance, live part G (roadmap 5.3 and 5.4): ADVERSARIAL TESTS AGAINST THE LIVE INGEST GATEWAY (127.0.0.1:9443).
# Attacker = throwaway identity customer-test-003 / zz-attacker (1-day certificate from the real CA) plus a rogue CA, real gRPC calls.
# Checks: no client certificate and a rogue-CA certificate are refused; a valid certificate whose events claim another tenant, endpoint or
# identity URI gets PERMISSION_DENIED; empty batch and wrong schema are refused; an honest event is accepted and stored under the
# certificate tenant only; a replay is a duplicate; a deny-list line makes the gateway answer "certificate revoked" and lifting it works.
# Changes made and undone: one temporary line in /etc/ghostit/revoked/revoked.txt (file restored and compared byte for byte), attacker
# certificate and keys deleted. Leaves 2 test events in storage under customer-test-003. Needs sudo, the repo .env and the control image
# (it carries python grpc). Exit code 0 only if every check passes. Result 19 Dec 2026: 11 of 11 passed.
main() {
  cd ~/ghostlayer-ghostit || return 1
  set -a; . ./.env; set +a
  sudo -v || return 1
  ( while true; do sudo -n -v 2>/dev/null; sleep 50; done ) & KA=$!
  W=$(mktemp -d ~/tr/attack.XXXXXX); chmod 700 "$W"
  RF=/etc/ghostit/revoked/revoked.txt; LINE="customer-test-003/zz-attacker"; PKI=/etc/ghostit/secrets/pki
  CID=$(docker image inspect -f '{{.Id}}' ghostlayer-ghostit-control:latest) || return 1
  cleanup() {
    sudo sh -c 'cp -p "$1" "$0.new" && mv -f "$0.new" "$0"' "$RF" "$W/revoked.orig" 2>/dev/null
    if sudo cmp -s "$RF" "$W/revoked.orig"; then echo "revocation file identical to the original: yes"; else echo "revocation file identical to the original: NO, check $RF"; fi
    sudo rm -f $PKI/agents/customer-test-003__zz-attacker.crt $PKI/agents/customer-test-003__zz-attacker.key
    find "$W" -maxdepth 1 -type f \( -name "*.key" -o -name "*.crt" -o -name "*.csr" -o -name "*.srl" \) -delete; kill $KA 2>/dev/null
  }
  sudo cp -p "$RF" "$W/revoked.orig" || { echo "ABORT: cannot back up the revocation file"; return 1; }
  trap cleanup EXIT
  docker run --rm --network host --entrypoint python "$CID" -c "import grpc; print('grpc', grpc.__version__)" </dev/null 2>&1 | tail -1
  docker run --rm --entrypoint python "$CID" -c "import grpc" </dev/null >/dev/null 2>&1 || { echo "ABORT: no grpc in the control image"; return 1; }

  echo "== building the attacker identities =="
  sudo bash scripts/pki.sh agent $PKI customer-test-003 zz-attacker 1 | sed -E 's#/etc/ghostit/secrets/pki/##'
  B=$PKI/agents/customer-test-003__zz-attacker
  ( umask 077
    sudo cat $B.crt > $W/atk.crt; sudo cat $B.key > $W/atk.key; sudo cat $PKI/ca.crt > $W/ca.crt
    openssl ecparam -name prime256v1 -genkey -noout -out $W/rogue-ca.key
    openssl req -x509 -new -key $W/rogue-ca.key -sha256 -days 2 -subj "/CN=Rogue CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out $W/rogue-ca.crt
    openssl ecparam -name prime256v1 -genkey -noout -out $W/rogue.key
    openssl req -new -key $W/rogue.key -subj "/CN=vm-test" -out $W/rogue.csr
    openssl x509 -req -in $W/rogue.csr -CA $W/rogue-ca.crt -CAkey $W/rogue-ca.key -CAcreateserial -days 2 -sha256 -out $W/rogue.crt \
      -extfile <(printf "subjectAltName=URI:spiffe://ghostit.local/tenant/customer-test-001/endpoint/vm-test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n") 2>/dev/null )
  ls $W | tr '\n' ' '; echo

  cat > $W/client.py <<'PYEOF'
import grpc, sys, time, uuid, json, os
W = "/w"
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else:
            out.append(b); break
    return bytes(out)
def fs(num, s):
    b = s.encode(); return varint(num << 3 | 2) + varint(len(b)) + b
def fv(num, n): return varint(num << 3) + varint(n)
def event(seq, boot, eid, tenant="", endpoint="", ident="", schema=1, prio=1):
    b = fv(1, schema)
    if tenant: b += fs(2, tenant)
    if endpoint: b += fs(3, endpoint)
    if ident: b += fs(4, ident)
    return b + fs(5, eid) + fs(6, boot) + fv(7, seq) + fv(8, int(time.time() * 1e9)) + fs(10, "linux") + fs(11, "zz_attack_marker") + fv(12, prio)
def batch(evs): return b"".join(varint(1 << 3 | 2) + varint(len(e)) + e for e in evs)
def rv(b, i):
    n = 0; s = 0
    while True:
        c = b[i]; i += 1; n |= (c & 0x7F) << s; s += 7
        if not c & 0x80: return n, i
def parse(b):
    i = 0; d = {}
    while i < len(b):
        k, i = rv(b, i); wt = k & 7
        if wt == 0: v, i = rv(b, i); d[k >> 3] = v
        elif wt == 2: l, i = rv(b, i); i += l
        else: break
    return d
def call(cert, key, payload):
    kw = dict(root_certificates=open(W + "/ca.crt", "rb").read())
    if cert: kw.update(private_key=open(key, "rb").read(), certificate_chain=open(cert, "rb").read())
    ch = grpc.secure_channel("localhost:9443", grpc.ssl_channel_credentials(**kw))
    m = ch.unary_unary("/ghostit.v1.Ingest/SendBatch", request_serializer=lambda x: x, response_deserializer=lambda x: x)
    try:
        d = parse(m(payload, timeout=10))
        return ("OK", {"durable": bool(d.get(2, 0)), "accepted": d.get(3, 0), "dup": d.get(4, 0)})
    except grpc.RpcError as e:
        return ("ERR", e.code().name, (e.details() or "")[:80])
    finally:
        ch.close()
res = []
def check(name, ok, detail):
    print(("PASS  " if ok else "FAIL  ") + name + "   [" + str(detail) + "]"); res.append(ok)
def refused(r): return r[0] == "ERR"
phase = sys.argv[1]
A = (W + "/atk.crt", W + "/atk.key")
if phase == "p1":
    boot = str(uuid.uuid4()); e1 = str(uuid.uuid4()); e2 = str(uuid.uuid4())
    json.dump({"boot": boot, "e1": e1, "e2": e2}, open(W + "/ids.json", "w"))
    ok = batch([event(1, boot, str(uuid.uuid4()))])
    r = call(None, None, ok); check("no client certificate is refused", refused(r), r)
    r = call(W + "/rogue.crt", W + "/rogue.key", ok); check("certificate from a rogue CA (claiming tenant 001) is refused", refused(r), r)
    r = call(*A, batch([event(1, boot, str(uuid.uuid4()), tenant="customer-test-001")])); check("valid cert of 003 claiming tenant 001 in the event: PERMISSION_DENIED", r[:2] == ("ERR", "PERMISSION_DENIED"), r)
    r = call(*A, batch([event(1, boot, str(uuid.uuid4()), endpoint="vm-test")])); check("valid cert of 003 claiming endpoint vm-test: PERMISSION_DENIED", r[:2] == ("ERR", "PERMISSION_DENIED"), r)
    r = call(*A, batch([event(1, boot, str(uuid.uuid4()), ident="spiffe://ghostit.local/tenant/customer-test-001/endpoint/vm-test")])); check("valid cert of 003 claiming the 001 identity URI: PERMISSION_DENIED", r[:2] == ("ERR", "PERMISSION_DENIED"), r)
    r = call(*A, batch([])); check("empty batch: INVALID_ARGUMENT", r[:2] == ("ERR", "INVALID_ARGUMENT"), r)
    r = call(*A, batch([event(1, boot, str(uuid.uuid4()), schema=2)])); check("wrong schema version: INVALID_ARGUMENT", r[:2] == ("ERR", "INVALID_ARGUMENT"), r)
    good = batch([event(1, boot, e1)])
    r = call(*A, good); check("honest event from 003 is accepted and durable", r[0] == "OK" and r[1]["durable"] and r[1]["accepted"] == 1, r)
    r = call(*A, good); check("replay of the same batch: duplicate, not accepted again", r[0] == "OK" and r[1]["dup"] == 1 and r[1]["accepted"] == 0, r)
else:
    ids = json.load(open(W + "/ids.json"))
    b2 = batch([event(2, ids["boot"], ids["e2"])])
    r = call(*A, b2)
    if phase == "p2": check("revoked endpoint is refused: UNAUTHENTICATED revoked", r[:2] == ("ERR", "UNAUTHENTICATED") and "revoked" in r[2], r)
    else: check("after the revocation is lifted the same event is accepted", r[0] == "OK" and r[1]["durable"] and r[1]["accepted"] == 1, r)
print("PHASE %s: %d checks, %d failed" % (phase, len(res), res.count(False)))
PYEOF

  run() { docker run --rm --network host --user "$(id -u):$(id -g)" -v "$W:/w" --entrypoint python "$CID" /w/client.py "$1" </dev/null 2>&1; }
  T0=$(date '+%F %T'); : > $W/out.txt
  echo; echo "== phase 1: attacks and honest traffic =="; run p1 | tee -a $W/out.txt
  echo; echo "== phase 2: revoke the attacker endpoint (deny-list line outside the managed block) =="
  sudo sh -c 'cp -p "$0" "$0.new" && printf "\n%s\n" "$1" >> "$0.new" && mv -f "$0.new" "$0"' "$RF" "$LINE"; sleep 6
  run p2 | tee -a $W/out.txt
  echo; echo "== phase 3: lift the revocation (original file restored) =="
  sudo sh -c 'cp -p "$1" "$0.new" && mv -f "$0.new" "$0"' "$RF" "$W/revoked.orig"; sleep 6
  run p3 | tee -a $W/out.txt
  FAILS=$(grep -c '^FAIL' $W/out.txt)

  echo; echo "== gateway log since the test (rejections, identities as logged) =="
  docker logs --since "$(date -d "$T0" -u '+%Y-%m-%dT%H:%M:%SZ')" ghostit-gateway 2>&1 | grep -i -E 'rejected|revoked' | cut -c1-170 | tail -8

  echo; echo "== storage: where did the accepted marker events end up? (polling up to 6 min) =="
  E1=$(python3 -c "import json;print(json.load(open('$W/ids.json'))['e1'])"); E2=$(python3 -c "import json;print(json.load(open('$W/ids.json'))['e2'])")
  CH() { docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null 2>&1; }
  seen=""
  for i in $(seq 1 24); do
    seen=$(CH "SELECT customer_id, count() FROM ghost_events WHERE received_dt > now() - INTERVAL 40 MINUTE AND event_uuid IN ('$E1','$E2') GROUP BY customer_id FORMAT TSV")
    [ -n "$seen" ] && break; sleep 15
  done
  echo "rows by customer for the two marker events: ${seen:-none yet}"
  other=$(CH "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 40 MINUTE AND event_uuid IN ('$E1','$E2') AND customer_id != 'customer-test-003' FORMAT TSV")
  echo "marker rows under any tenant other than customer-test-003: $other (must be 0)"
  [ "$other" = 0 ] || FAILS=$((FAILS+1))
  echo; echo "== summary =="
  echo "failed checks: $FAILS"
  echo "containers: $(docker ps -q | wc -l), unhealthy: $(docker ps -f health=unhealthy -q | wc -l)"
  [ "$FAILS" = 0 ]
}
main
