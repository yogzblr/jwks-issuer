#!/bin/sh
# K-4 regression and renewal soak. Runs the REAL agent image (JWT mode, mTLS, --tenant-id piko-jwt, the
# Piko selector) against the running compose stack (make e2e-up, make agent-image first): through the
# real LB, NGINX edge, gateway-sim and issuer, with a real Piko server. The agent's certificate belongs
# to the registry tenant "payments", not to the Piko selector, and the issuer's TOKEN_TTL is the test
# value (20 s, floor 10 s), so the agent renews about every 12 s. A request goes through the tunnel
# once per second until MIN_RENEWALS renewals are done. Fails on a renewal failure, a non-2xx answer
# or too few renewals. Usage: agent-renewal.sh [MIN_RENEWALS=5]
set -u
cd "$(dirname "$0")/.."
MIN=${1:-5}
DC="docker compose --env-file .env.example --env-file .generated/secrets.env"
C=.generated/certs
NET=piko-e2e_piko-net
SVC=https://localhost:18444/internal/v1
NAME=piko-renewal-agent
W=$(mktemp -d)
svc() { who=$1; shift; curl -s --cacert $C/piko-service-ca.pem --cert $C/$who.pem --key $C/$who.key -H 'Content-Type: application/json' "$@"; }
jget() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))"; }
cleanup() {
  docker rm -f $NAME >/dev/null 2>&1
  for a in $(svc svc-admin $SVC/agents | python3 -c "import json,sys; print(' '.join(a['id'] for a in json.load(sys.stdin)['agents'] if a['cert_serial']))"); do
    svc svc-admin -X POST $SVC/agents/$a/reset-enrollment >/dev/null
  done
  rm -rf "$W"
}
trap cleanup EXIT
docker rm -f $NAME >/dev/null 2>&1
for a in $(svc svc-admin $SVC/agents | python3 -c "import json,sys; print(' '.join(a['id'] for a in json.load(sys.stdin)['agents'] if a['cert_serial']))"); do
  svc svc-admin -X POST $SVC/agents/$a/reset-enrollment >/dev/null
done
KEY=$(svc svc-enroll -d '{"tenant_id":"payments","cluster":"k8"}' $SVC/enrollment-tokens | jget token)
case "$KEY" in pke_*) ;; *) echo "FAIL: no enrollment key: $KEY"; exit 1;; esac
mkdir -p $W/mtls $W/enroll
cp $C/agent-a.pem $W/mtls/tls.crt; cp $C/agent-a.key $W/mtls/tls.key; cp $C/piko-test-ca.pem $W/mtls/ca.crt
printf '%s' "$KEY" > $W/enroll/key
chmod -R a+rX $W
docker run -d --name $NAME --network $NET -p 127.0.0.1:19100:9100 --read-only \
  --tmpfs /var/lib/piko-tunnel:uid=65532,gid=65532,mode=0700 \
  -v $W/mtls:/mtls:ro -v $W/enroll:/enroll:ro piko-compose/agent:dev \
  --piko-url=https://lb:8443/proxy/k8 --tls-server-name=lb --tenant-id=piko-jwt \
  --endpoint-id=orders-api --endpoint-url=http://echo:9000 --mtls=true --mtls-dir=/mtls \
  --enrollment-token-file=/enroll/key --metrics-addr=:9100 --drain-timeout=5s >/dev/null || exit 1
req() { curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18000/soak 2>/dev/null; }
metric() { curl -s -m 2 http://127.0.0.1:19100/metrics 2>/dev/null | awk -v m="$1" '$1==m || $1 ~ "^"m"{" {s+=$2} END{print s+0}'; }
i=0; until [ "$(req)" = 200 ] || [ $i -ge 30 ]; do i=$((i+1)); sleep 1; done
[ "$(req)" = 200 ] || { echo "FAIL: the tunnel did not come up"; docker logs $NAME 2>&1 | tail -20; exit 1; }
T0=$(date +%s); sent=0; bad=0; ren=0; fails=0
while [ "$ren" -lt "$MIN" ]; do
  code=$(req); sent=$((sent+1))
  case "$code" in 2??) ;; *) bad=$((bad+1)); echo "non-2xx: $code at +$(( $(date +%s)-T0 ))s";; esac
  ren=$(metric tunnel_renewals_total); fails=$(metric tunnel_renew_failures_total)
  [ "$fails" -gt 0 ] && break
  [ $(( $(date +%s)-T0 )) -gt $((MIN*40+60)) ] && break
  sleep 1
done
echo "renewals=$ren renew_failures=$fails requests=$sent non_2xx=$bad seconds=$(( $(date +%s)-T0 ))"
if [ "$ren" -ge "$MIN" ] && [ "$fails" -eq 0 ] && [ "$bad" -eq 0 ]; then echo "agent renewal: ok"; exit 0; fi
echo "agent renewal: FAILED"; docker logs $NAME 2>&1 | tail -30; exit 1
