#!/bin/sh
# Stage the issuer build context in .generated/issuer-src with a vendor/ directory made on the host.
# Container builds in some sandboxes cannot fetch Go modules (TLS interception by the egress proxy); vendoring on the host
# avoids that. On a normal network this step is harmless. The staged copy is a build input only; issuer/ is not changed.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/../../issuer"
DST="$HERE/.generated/issuer-src"
rm -rf "$DST"; mkdir -p "$DST"
(cd "$SRC" && tar --exclude=./vendor -cf - .) | (cd "$DST" && tar -xf -)
(cd "$DST" && go mod vendor)
echo "issuer build context ready in $DST"
