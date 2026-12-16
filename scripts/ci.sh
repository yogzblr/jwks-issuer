#!/bin/sh
# CI entry point: formatting, vet, staticcheck, tests with -race, licence gate, vulnerability scan.
# No vendor-specific workflow yet; any CI runs this script.
set -eu
cd "$(dirname "$0")/.."
export PATH="$PATH:$(go env GOPATH)/bin"
MODS="issuer agent test/e2e"
[ -f ocsp/go.mod ] && MODS="$MODS ocsp"
SKIPPED=""

echo "== gofmt"
bad=$(for m in $MODS; do gofmt -l "$m"; done)
[ -z "$bad" ] || { echo "gofmt needed:"; echo "$bad"; exit 1; }

for m in $MODS; do
  echo "== $m: go vet"; (cd "$m" && go vet ./...)
  if command -v staticcheck >/dev/null 2>&1; then
    echo "== $m: staticcheck"; (cd "$m" && staticcheck ./...)
  else
    echo "SKIPPED staticcheck (not installed: go install honnef.co/go/tools/cmd/staticcheck@latest)"; SKIPPED="$SKIPPED staticcheck"
  fi
  echo "== $m: go test -race"; (cd "$m" && go test -race -count=1 ./...)
done

# Files behind build tags are invisible to the loop above: the end-to-end scenarios (tag e2e) and the handoff stress test (tag stress).
echo "== test/e2e: go vet -tags e2e"; (cd test/e2e && go vet -tags e2e ./...)
echo "== agent: go vet -tags stress"; (cd agent && go vet -tags stress ./...)
if command -v staticcheck >/dev/null 2>&1; then
  echo "== test/e2e: staticcheck -tags e2e"; (cd test/e2e && staticcheck -tags e2e ./...)
  echo "== agent: staticcheck -tags stress"; (cd agent && staticcheck -tags stress ./...)
fi

echo "== licences"; python3 scripts/licenses.py

echo "== govulncheck"
if command -v govulncheck >/dev/null 2>&1; then
  for m in $MODS; do
    if out=$(cd "$m" && govulncheck ./... 2>&1); then echo "$m: $(echo "$out" | tail -1)"
    elif echo "$out" | grep -q "fetching vulnerabilities"; then
      echo "SKIPPED govulncheck for $m: vulnerability database unreachable"; SKIPPED="$SKIPPED govulncheck($m)"
    else echo "$out"; exit 1; fi
  done
else
  echo "SKIPPED govulncheck (not installed)"; SKIPPED="$SKIPPED govulncheck"
fi
[ -z "$SKIPPED" ] || echo "ci: finished with SKIPPED checks:$SKIPPED"
echo "ci: ok"
