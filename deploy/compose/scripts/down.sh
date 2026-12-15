#!/bin/sh
# Remove containers, networks and volumes (generated files and passwords are kept: make clean-generated removes them).
set -eu
cd "$(dirname "$0")/.."
[ -s .generated/secrets.env ] || { echo "nothing to do"; exit 0; }
docker compose --env-file .env.example --env-file .generated/secrets.env --profile '*' down -v --remove-orphans
rm -rf .generated/certs
