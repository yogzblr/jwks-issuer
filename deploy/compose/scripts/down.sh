#!/bin/sh
# Remove containers, networks and volumes (generated files and passwords are kept: make clean-generated removes them).
set -eu
cd "$(dirname "$0")/.."
[ -s .generated/secrets.env ] || { echo "nothing to do"; exit 0; }
docker compose --env-file .env.example --env-file .generated/secrets.env --profile '*' down -v --remove-orphans
# certgen runs as root, so the host user may not be able to delete its files: fall back to a container.
rm -rf .generated/certs 2>/dev/null || docker run --rm -v "$PWD/.generated:/g" --entrypoint rm "$(sed -n 's/^NGINX_IMAGE=//p' .env.example)" -rf /g/certs
