#!/bin/sh
# Bring the compose stack up and wait for health. Idempotent. Generates passwords on first run.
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
scripts/prepare-issuer.sh
# The issuer reads the runtime database password from a file (it is re-read for every new connection).
mkdir -p .generated/issuer-secrets
chmod 755 .generated/issuer-secrets   # also repairs a folder left at 700 by an earlier run, and a strict user umask
. ./.generated/secrets.env
( umask 022; printf '%s' "$RUNTIME_PASSWORD" > .generated/issuer-secrets/db_password )   # test stack only: the container runs as uid 65532
scripts/render-edge.sh
DC="docker compose --env-file .env.example --env-file .generated/secrets.env"
$DC up -d --build
# Wait ourselves: "up --wait" treats the one-shot jobs (certgen, flyway, openbao-init) that exit 0 as failures.
ONESHOT=" certgen flyway openbao-init seed "
i=0
while :; do
  bad=""
  for line in $($DC ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}'); do
    svc=${line%%|*}; rest=${line#*|}; state=${rest%%|*}; rest=${rest#*|}; health=${rest%%|*}; code=${rest#*|}
    case "$ONESHOT" in
      *" $svc "*) [ "$state" = exited ] && [ "$code" = 0 ] || bad="$bad $svc($state)";;
      *) [ "$state" = running ] && [ "$health" = healthy ] || bad="$bad $svc($state/$health)";;
    esac
  done
  [ -z "$bad" ] && break
  i=$((i+1)); [ $i -gt 120 ] && { echo "not healthy after 240s:$bad" >&2; $DC ps -a; exit 1; }
  sleep 2
done
$DC ps -a --format '{{.Service}}  {{.State}}  {{.Health}}  exit={{.ExitCode}}'
echo "e2e stack is up"
