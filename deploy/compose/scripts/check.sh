#!/bin/sh
# Session 0 smoke checks against the running compose stack (make e2e-up first).
# Prints PASS/FAIL per check and exits non-zero if any failed. No check is silently skipped.
cd "$(dirname "$0")/.."
DC="docker compose --env-file .env.example --env-file .generated/secrets.env"
C=.generated/certs
LB=https://localhost:18443
FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1  ($2)"; FAIL=$((FAIL+1)); }
expect() { # name want got
  if [ "$3" = "$2" ]; then pass "$1 -> $3"; else fail "$1" "want $2 got $3"; fi
}
agent() { python3 -c "import json,sys; a=[x for x in json.load(open('$C/agents.json')) if x['name']=='$1'][0]; print(a['$2'])"; }
call() { # cert-name [extra curl args...]  -> http code (000 = no HTTP response)
  n=$1; shift
  curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/$n.pem --key $C/$n.key -X POST "$@" $LB/proxy/k8/v1/token 2>/dev/null
}
urlenc() { python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$1"; }

# 1. services
bad=$($DC ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}' | awk -F'|' '
  $1~/^(certgen|flyway|openbao-init)$/ { if ($2!="exited"||$4!="0") print $1; next }
  { if ($2!="running"||$3!="healthy") print $1 }')
[ -z "$bad" ] && pass "every service healthy (one-shot jobs exited 0)" || fail "service health" "$bad"

# 2. token request through lb reaches gateway-sim; gateway-sim answers 502 because no issuer exists yet
if $DC ps --format '{{.Service}}' | grep -qx issuer; then want=any; else want=502; fi
got=$(call agent-a)
[ "$want" = any ] && pass "token request through lb with a valid certificate -> $got" || expect "token request through lb, no issuer yet (gateway-sim 502)" 502 "$got"
$DC logs gateway-sim 2>&1 | grep -q '"POST /proxy/k8/v1/token" -> /v1/token 502' && pass "request visible in gateway-sim log (rewritten to /v1/token)" || fail "gateway-sim log" "no entry"

# 3. no client certificate / wrong CA / expired are refused at the LB (400, never forwarded)
expect "no client certificate refused" 400 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem -X POST $LB/proxy/k8/v1/token)"
expect "certificate from another CA refused" 400 "$(call agent-other-ca)"
expect "expired certificate refused" 400 "$(call agent-expired)"
expect "forged X-LB-* headers without a certificate refused" 400 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem -H 'X-LB-Client-Verify: SUCCESS' -H 'X-LB-Client-Serial: 01' -H 'X-LB-Client-Issuer: x' -X POST $LB/proxy/k8/v1/token)"

# 4. a client-supplied X-LB-* value never reaches the edge: the edge logs the REAL serial
call agent-a -H 'X-LB-Client-Serial: DEADBEEF' -H 'X-LB-Client-Verify: SUCCESS' >/dev/null
SER=$(agent agent-a serial); ISS=$(agent agent-a issuer_dn)
if $DC logs edge 2>&1 | tail -5 | grep -q "serial=$SER"; then pass "edge saw the LB-derived serial, not the forged one"; else fail "header overwrite" "edge log lacks serial=$SER"; fi
$DC logs edge 2>&1 | grep -q 'serial=DEADBEEF' && fail "header overwrite" "forged serial reached the edge" || pass "forged serial never appears in the edge log"

# 5. revocation: revoked serial -> 403 from NGINX; restored -> 502 again; stopped ocsp -> fail closed
EI=$(urlenc "$ISS")
$DC exec -T ocsp-stub /usr/local/bin/prog ctl PUT "/v1/revocations/$EI/$SER" >/dev/null
expect "revoked serial refused" 403 "$(call agent-a)"
expect "other (unrevoked) agent still reaches the gateway" 502 "$(call agent-b)"
$DC exec -T ocsp-stub /usr/local/bin/prog ctl DELETE "/v1/revocations/$EI/$SER" >/dev/null
expect "after un-revoking the request passes again" 502 "$(call agent-a)"
$DC stop ocsp-stub >/dev/null 2>&1
# auth_request turns an unreachable status service into 500 (not 403): refused and never forwarded.
expect "ocsp-stub stopped: fail closed (auth_request error -> 500)" 500 "$(call agent-a)"
$DC start ocsp-stub >/dev/null 2>&1
i=0; until [ "$(call agent-a)" = 502 ] || [ $i -ge 15 ]; do i=$((i+1)); sleep 1; done
expect "ocsp-stub back: requests pass again" 502 "$(call agent-a)"

# 6. legacy listener answers 404 for the enroll and token paths (E-13 preview)
for p in /proxy/k8/v1/token /proxy/k8/v1/enroll /v1/token /v1/enroll; do
  code=$($DC exec -T edge sh -c "wget -S -qO- --post-data='' http://127.0.0.1:8082$p 2>&1 | head -1 | awk '{print \$2}'")
  expect "legacy port $p" 404 "$code"
done

# 7. OpenBao Transit: sign with the periodic issuer token; the tokens are scoped
NET=piko-e2e_piko-net
bao() { docker run --rm --network $NET -v piko-e2e_openbao-tokens:/tokens:ro -e BAO_ADDR=http://openbao:8200 --entrypoint sh "${OPENBAO_IMAGE:-openbao/openbao:2.7.3}" -c "$1" 2>&1; }
IN=$(printf 'eyJhbGciOiJFUzI1NiJ9.e30' | base64 | tr -d '\n')
out=$(bao "BAO_TOKEN=\$(cat /tokens/issuer.token) bao write -format=json transit/sign/piko-jwt/sha2-256 input=$IN marshaling_algorithm=jws")
echo "$out" | grep -q '"signature": *"vault:v1:' && pass "Transit signs with the issuer's periodic token (ecdsa-p256, jws)" || fail "transit sign" "$out"
out=$(bao "BAO_TOKEN=\$(cat /tokens/issuer.token) bao token lookup -format=json")
echo "$out" | tr -d ' \n' | grep -q '"period":2592000' && echo "$out" | tr -d ' \n' | grep -q '"policies":\["piko-issuer"\]' && pass "issuer token is periodic (720h) with only the piko-issuer policy" || fail "issuer token" "$out"
out=$(bao "BAO_TOKEN=\$(cat /tokens/issuer.token) bao write -f transit/keys/piko-jwt/rotate")
echo "$out" | grep -qi 'permission denied' && pass "issuer token cannot rotate the key" || fail "issuer token must not rotate" "$out"
out=$(bao "BAO_TOKEN=\$(cat /tokens/rotate.token) bao write transit/sign/piko-jwt/sha2-256 input=$IN")
echo "$out" | grep -qi 'permission denied' && pass "rotation token cannot sign" || fail "rotation token must not sign" "$out"
out=$(bao "BAO_TOKEN=\$(cat /tokens/issuer.token) bao read -format=json transit/keys/piko-jwt")
echo "$out" | tr -d ' \n' | grep -q '"type":"ecdsa-p256"' && echo "$out" | tr -d ' \n' | grep -q '"exportable":false' && pass "key piko-jwt is ecdsa-p256, not exportable" || fail "key properties" "$out"

# 8. PostgreSQL roles: runtime role cannot do DDL, migration role can
. ./.generated/secrets.env
q() { docker run --rm --network $NET -e PGPASSWORD="$2" postgres:18.7-alpine psql -h postgres -U "$1" -d piko_issuer -tAc "$3" 2>&1; }
out=$(q piko_issuer "$RUNTIME_PASSWORD" "CREATE TABLE should_fail(x int)")
echo "$out" | grep -qi 'permission denied' && pass "runtime role has no DDL" || fail "runtime DDL" "$out"
out=$(q piko_migrate "$MIGRATE_PASSWORD" "SELECT version FROM flyway_schema_history ORDER BY installed_rank DESC LIMIT 1")
[ "$out" = 1 ] && pass "flyway applied migration V1 (empty baseline)" || fail "flyway history" "$out"

echo; [ $FAIL -eq 0 ] && echo "check: all passed" || echo "check: $FAIL FAILED"
exit $FAIL
