#!/bin/sh
# Fetch Piko at the pinned commit into .generated/piko-src and vendor its Go dependencies on the
# host, so the container build (Piko's own build/Dockerfile, unmodified) needs no network access.
# Piko's source is never modified; only a vendor/ directory is added to this generated copy.
set -eu
PIKO_COMMIT=5582231
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/.generated/piko-src"
if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$HERE/.generated"
  git clone -q https://github.com/andydunstall/piko.git "$SRC"
fi
cd "$SRC"
if [ "$(git rev-parse --short=7 HEAD)" != "$PIKO_COMMIT" ]; then
  git fetch -q origin 2>/dev/null || true
  git checkout -q "$PIKO_COMMIT"
fi
[ "$(git rev-parse --short=7 HEAD)" = "$PIKO_COMMIT" ] || { echo "piko is not at $PIKO_COMMIT" >&2; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "piko source is modified" >&2; exit 1
fi
[ -f vendor/modules.txt ] || go mod vendor
echo "piko source ready at $SRC ($PIKO_COMMIT)"
