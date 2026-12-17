#!/bin/sh
# Session 6 smoke test for the "agents" compose profile: the agent image, run non-root with a
# read-only root filesystem, connects to a Piko server that trusts one static key (no issuer yet)
# and carries a request from the Piko proxy port to the echo backend.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
mkdir -p .generated
if [ ! -s .generated/secrets.env ]; then
  # In a subshell: a umask left at 077 would make later folders unreadable for the containers (K-9).
  ( umask 077
    { echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)"
      echo "MIGRATE_PASSWORD=$(openssl rand -hex 16)"
      echo "RUNTIME_PASSWORD=$(openssl rand -hex 16)"; } > .generated/secrets.env )
fi
scripts/prepare-images.sh
scripts/prepare-piko.sh
scripts/prepare-agent.sh
(cd ../../agent && go run ./test/statickeys -out "$HERE/.generated/static")
DC="docker compose --env-file .env.example --env-file .generated/secrets.env --profile agents"
$DC up -d --build piko-static echo agent-static
fail=0
i=0
until curl -fsS -H 'x-piko-endpoint: orders-api' http://127.0.0.1:18020/hello/world >/tmp/agent-smoke.out 2>/dev/null; do
  i=$((i+1)); [ $i -gt 30 ] && { echo "FAIL: no answer through the tunnel"; $DC logs --no-color agent-static | tail -20; exit 1; }
  sleep 1
done
grep -q '"path":"/hello/world"' /tmp/agent-smoke.out && echo "ok: request crossed the tunnel to echo" || { echo "FAIL: unexpected body"; cat /tmp/agent-smoke.out; fail=1; }
ID=$($DC ps -q agent-static)
user=$(docker inspect -f '{{.Config.User}}' "$ID"); ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$ID")
[ "$user" = "65532:65532" ] && echo "ok: runs as $user" || { echo "FAIL: user $user"; fail=1; }
[ "$ro" = "true" ] && echo "ok: read-only root filesystem" || { echo "FAIL: rootfs not read-only"; fail=1; }
docker run --rm --entrypoint /bin/sh piko-compose/agent:dev -c true >/dev/null 2>&1 && { echo "FAIL: the image has a shell"; fail=1; } || echo "ok: no shell in the image"
if $DC logs --no-color agent-static | grep -q "$(cat .generated/static/agent-token)"; then echo "FAIL: the token is in the agent log"; fail=1; else echo "ok: token not in the agent log"; fi
echo "agent health: $($DC exec -T piko-static wget -qO- http://agent-static:9100/readyz 2>&1 || true)"
[ $fail = 0 ] && echo "agent smoke: ok" || { echo "agent smoke: FAILED"; exit 1; }
