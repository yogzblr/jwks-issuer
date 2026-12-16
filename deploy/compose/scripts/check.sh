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
  $1~/^(certgen|flyway|openbao-init|seed)$/ { if ($2!="exited"||$4!="0") print $1; next }
  { if ($2!="running"||$3!="healthy") print $1 }')
[ -z "$bad" ] && pass "every service healthy (one-shot jobs exited 0)" || fail "service health" "$bad"

# 2. token request through lb reaches gateway-sim; gateway-sim answers 502 because no issuer exists yet
# With the issuer running, a valid certificate and no credential reaches the issuer, which answers 401 (JSON).
# (Session 0, before the issuer existed, expected 502 from gateway-sim.)
if $DC ps --format '{{.Service}}' | grep -qx issuer; then UP=401; else UP=502; fi
got=$(call agent-a)
expect "token request through lb with a valid certificate (UP=$UP)" $UP "$got"
$DC logs gateway-sim 2>&1 | grep -q "\"POST /proxy/k8/v1/token\" -> /v1/token $UP" && pass "request visible in gateway-sim log (rewritten to /v1/token)" || fail "gateway-sim log" "no entry"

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
expect "other (unrevoked) agent still reaches the gateway" $UP "$(call agent-b)"
$DC exec -T ocsp-stub /usr/local/bin/prog ctl DELETE "/v1/revocations/$EI/$SER" >/dev/null
expect "after un-revoking the request passes again" $UP "$(call agent-a)"
$DC stop ocsp-stub >/dev/null 2>&1
# auth_request turns an unreachable status service into 500 (not 403): refused and never forwarded.
expect "ocsp-stub stopped: fail closed (auth_request error -> 500)" 500 "$(call agent-a)"
$DC start ocsp-stub >/dev/null 2>&1
i=0; until [ "$(call agent-a)" = $UP ] || [ $i -ge 15 ]; do i=$((i+1)); sleep 1; done
expect "ocsp-stub back: requests pass again" $UP "$(call agent-a)"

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
echo "$out" | grep -Eq '"signature": *"vault:v[0-9]+:' && pass "Transit signs with the issuer's periodic token (ecdsa-p256, jws)" || fail "transit sign" "$out"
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
[ "$out" = 3 ] && pass "flyway applied the migrations up to V3" || fail "flyway history" "$out"

# 9. Issuer (session 4): enrollment through the LB, a token, and a Piko server that accepts it
SVC=https://localhost:18444/internal/v1
svc() { who=$1; shift; curl -s --cacert $C/piko-service-ca.pem --cert $C/$who.pem --key $C/$who.key -H 'Content-Type: application/json' "$@"; }
jget() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))"; }
AID_OLD=$(svc svc-admin $SVC/agents | python3 -c "import json,sys; print(' '.join(a['id'] for a in json.load(sys.stdin)['agents'] if a['cert_serial']))")
for a in $AID_OLD; do svc svc-admin -X POST $SVC/agents/$a/reset-enrollment >/dev/null; done   # lets make e2e run again on the same stack
KEY=$(svc svc-enroll -d '{"tenant_id":"payments","cluster":"k8"}' $SVC/enrollment-tokens | jget token)
case "$KEY" in pke_*) pass "enrollment key created through the service API (mTLS, scope enroll-admin)";; *) fail "enrollment key" "$KEY";; esac
UUID=$(python3 -c 'import uuid; print(uuid.uuid4())')
ENR=$(curl -s --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $KEY" -d "{\"agent_uuid\":\"$UUID\"}" $LB/proxy/k8/v1/enroll)
CRED=$(echo "$ENR" | jget credential); JWT=$(echo "$ENR" | jget access_token)
case "$CRED" in pkc_*) pass "agent-a enrolled through lb: credential and first token returned (agent_id $(echo "$ENR" | jget agent_id | cut -c1-8)...)";; *) fail "enrollment through lb" "$ENR";; esac
REF=$(curl -s --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $CRED" -X POST $LB/proxy/k8/v1/token)
case "$(echo "$REF" | jget access_token)" in eyJ*) pass "/v1/token through lb with the credential returns a JWT";; *) fail "token refresh" "$REF";; esac
# K-4: X-Piko-Tenant-Id is a cross-check against the agent's REGISTRY tenant (payments), never the Piko selector (piko-jwt).
expect "token call carrying X-Piko-Tenant-Id: piko-jwt (the Piko selector, not the registry tenant payments) is 403" 403 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $CRED" -H 'X-Piko-Tenant-Id: piko-jwt' -X POST $LB/proxy/k8/v1/token)"
expect "token call with the matching registry tenant header is 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $CRED" -H 'X-Piko-Tenant-Id: payments' -X POST $LB/proxy/k8/v1/token)"
expect "token call shaped like the real agent's (no tenant header) is 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $CRED" -H 'X-Piko-Endpoint-Id: orders-api' -X POST $LB/proxy/k8/v1/token)"
expect "token request with the same certificate but a wrong credential" 401 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H 'Authorization: Bearer pkc_x' -X POST $LB/proxy/k8/v1/token)"
expect "second enrollment of the same certificate is 409" 409 "$(curl -s -o /dev/null -w '%{http_code}' --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $(svc svc-enroll -d '{"tenant_id":"payments","cluster":"k8","kind":"tenant","max_uses":2}' $SVC/enrollment-tokens | jget token)" -d "{\"agent_uuid\":\"$(python3 -c 'import uuid; print(uuid.uuid4())')\"}" $LB/proxy/k8/v1/enroll)"
curl -s http://localhost:19090/.well-known/jwks.json >/dev/null 2>&1; JW=$($DC exec -T piko-k8 wget -qO- http://issuer:8081/.well-known/jwks.json 2>/dev/null)
echo "$JW" | python3 -c "import json,sys; k=json.load(sys.stdin)['keys']; assert k and all(x['kty']=='EC' and x['crv']=='P-256' and x['alg']=='ES256' for x in k)" 2>/dev/null && pass "JWKS served to Piko: EC P-256 ES256 keys only" || fail "JWKS" "$JW"
# K-1: the agent always sends x-piko-tenant-id (--tenant-id piko-jwt), which Piko accepts only if the id is listed under
# upstream.tenants; with upstream.auth alone it answers "401 unknown tenant" and the tunnel never comes up.
# A hand-made piko agent with the issued JWT must be accepted by the compose piko-k8 and carry traffic to the echo backend.
docker rm -f piko-itest-agent >/dev/null 2>&1
docker run -d --rm --name piko-itest-agent --network $NET piko-compose/piko:5582231 agent http orders-api echo:9000 --connect.url http://piko-k8:8001 --connect.tenant-id piko-jwt --connect.token "$JWT" >/dev/null
i=0; code=000; until [ "$code" = 200 ] || [ $i -ge 12 ]; do i=$((i+1)); sleep 1; code=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18000/ 2>/dev/null); done
expect "piko-k8 accepted the issued JWT: traffic to endpoint orders-api reaches echo" 200 "$code"
docker rm -f piko-itest-agent >/dev/null 2>&1
# Fail closed (upstream.tenants has no open default tenant): an agent that names the tenant but presents no token is refused.
i=0; until [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18000/ 2>/dev/null)" != 200 ] || [ $i -ge 15 ]; do i=$((i+1)); sleep 1; done
docker run -d --rm --name piko-itest-agent-notoken --network $NET piko-compose/piko:5582231 agent http orders-api echo:9000 --connect.url http://piko-k8:8001 --connect.tenant-id piko-jwt >/dev/null
sleep 4; expect "an agent with the tenant id but no token is refused by piko-k8 (no listener: 502)" 502 "$(curl -s -o /dev/null -w '%{http_code}' -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18000/ 2>/dev/null)"
docker rm -f piko-itest-agent-notoken >/dev/null 2>&1
# A token for another endpoint is refused by Piko (piko.endpoints): the same JWT cannot listen for 'billing-api'.
docker run -d --rm --name piko-itest-agent2 --network $NET piko-compose/piko:5582231 agent http billing-api echo:9000 --connect.url http://piko-k8:8001 --connect.token "$(curl -s --cacert $C/piko-test-ca.pem --cert $C/agent-a.pem --key $C/agent-a.key -H "Authorization: Bearer $CRED" -X POST $LB/proxy/k8/v1/token | jget access_token)" >/dev/null
sleep 4; expect "a JWT without the endpoint in piko.endpoints is refused by Piko (no listener: 502 from the proxy)" 502 "$(curl -s -o /dev/null -w '%{http_code}' -H 'x-piko-endpoint: billing-api' http://127.0.0.1:18000/ 2>/dev/null)"
docker rm -f piko-itest-agent2 >/dev/null 2>&1
svc svc-admin -X POST $SVC/agents/$(echo "$ENR" | jget agent_id)/reset-enrollment >/dev/null

# K-4: the real agent image (mTLS, --tenant-id piko-jwt, registry tenant payments) enrolls and renews 3 times
# through the real LB, NGINX, gateway-sim and issuer while a request crosses the tunnel every second (needs: make agent-image).
if docker image inspect piko-compose/agent:dev >/dev/null 2>&1; then
  out=$(scripts/agent-renewal.sh 3 2>&1); echo "$out" | tail -3 | cut -c1-200
  echo "$out" | grep -q '^agent renewal: ok' && pass "real agent enrolled and renewed 3 times with traffic through the tunnel (no non-2xx)" || fail "real agent renewal" "$(echo "$out" | head -3 | cut -c1-200)"
else
  fail "real agent renewal" "image piko-compose/agent:dev missing (make agent-image)"
fi

echo; [ $FAIL -eq 0 ] && echo "check: all passed" || echo "check: $FAIL FAILED"
exit $FAIL
