#!/bin/sh
# Start only what the issuer integration tests need (postgres, flyway, openbao, openbao-init), publish them on
# 127.0.0.1, and write .generated/itest.env with the settings the tests read. Idempotent.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
mkdir -p .generated/itest
if [ ! -s .generated/secrets.env ]; then
  # In a subshell: a umask left at 077 would make later folders unreadable for the containers (K-9).
  ( umask 077
    { echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)"
      echo "MIGRATE_PASSWORD=$(openssl rand -hex 16)"
      echo "RUNTIME_PASSWORD=$(openssl rand -hex 16)"; } > .generated/secrets.env )
fi
for img in postgres:18.7-alpine openbao/openbao:2.7.3 flyway/flyway:11.20.3-alpine alpine:3.22; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null 2>&1 \
    || { m="public.ecr.aws/docker/library/$img"; docker pull -q "$m" >/dev/null && docker tag "$m" "$img"; } \
    || { echo "cannot get image $img" >&2; exit 1; }
done
. ./.generated/secrets.env
DC="docker compose --env-file .env.example --env-file .generated/secrets.env -f docker-compose.yml -f docker-compose.itest.yml"
$DC up -d postgres openbao openbao-init
$DC up -d --force-recreate flyway   # always re-run: applies new migration files to an existing volume
i=0
while :; do
  fl=$($DC ps -a --format '{{.Service}}|{{.State}}|{{.ExitCode}}' | tr '\n' ' ')
  case "$fl" in
    *"flyway|exited|0"*"openbao-init|exited|0"*|*"openbao-init|exited|0"*"flyway|exited|0"*) break;;
  esac
  case "$fl" in *"flyway|exited|"[1-9]*|*"openbao-init|exited|"[1-9]*) $DC logs flyway openbao-init | tail -30; echo "setup job failed" >&2; exit 1;; esac
  i=$((i+1)); [ $i -gt 90 ] && { echo "timeout: $fl" >&2; exit 1; }
  sleep 2
done
# Extract the tokens (test stack only) from the named volumes into files readable by the tests.
PROJ=${COMPOSE_PROJECT_NAME:-piko-e2e}
umask 077
docker run --rm -v "${PROJ}_openbao-tokens:/t:ro" alpine:3.22 cat /t/issuer.token > .generated/itest/issuer.token
docker run --rm -v "${PROJ}_openbao-tokens:/t:ro" alpine:3.22 cat /t/rotate.token > .generated/itest/rotate.token
docker run --rm -v "${PROJ}_openbao-admin:/a:ro" alpine:3.22 cat /a/root.token > .generated/itest/root.token
cat > .generated/itest.env <<ENV
export TEST_DB_RUNTIME_URL="postgres://piko_issuer:${RUNTIME_PASSWORD}@127.0.0.1:15432/piko_issuer?sslmode=disable"
export TEST_DB_MIGRATE_URL="postgres://piko_migrate:${MIGRATE_PASSWORD}@127.0.0.1:15432/piko_issuer?sslmode=disable"
export TEST_OPENBAO_ADDR="http://127.0.0.1:18200"
export TEST_OPENBAO_TOKEN_FILE="$HERE/.generated/itest/issuer.token"
export TEST_OPENBAO_ROTATE_TOKEN_FILE="$HERE/.generated/itest/rotate.token"
export TEST_OPENBAO_ROOT_TOKEN_FILE="$HERE/.generated/itest/root.token"
ENV
chmod 600 .generated/itest.env
echo "integration services are up; settings in deploy/compose/.generated/itest.env"
