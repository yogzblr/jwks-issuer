#!/bin/sh
# Copy the agent module to .generated/agent-src and vendor its Go dependencies on the host, so the
# image build needs no module download (the sandbox's TLS interception breaks it; see NOTES.md).
# The copy is a build input only; agent/ itself is untouched.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/../../agent"
DST="$HERE/.generated/agent-src"
mkdir -p "$DST"
rm -rf "$DST"/* "$DST"/.[!.]* 2>/dev/null || true
(cd "$SRC" && tar --exclude=vendor -cf - .) | (cd "$DST" && tar -xf -)
(cd "$DST" && go mod vendor)
echo "agent source ready at $DST"
