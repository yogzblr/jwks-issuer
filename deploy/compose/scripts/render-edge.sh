#!/bin/sh
# Render the REAL config/nginx/piko-edge.conf for compose: only placeholders and upstream
# addresses are substituted. The snippets are copied unchanged. A legacy listener is appended.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT="$HERE/.generated/edge"
LB_CIDR=${LB_CIDR:-172.30.77.0/24}
rm -rf "$OUT"; mkdir -p "$OUT/conf.d" "$OUT/snippets"
cp "$ROOT"/config/nginx/snippets/* "$OUT/snippets/"
: > "$OUT/conf.d/default.conf"
python3 - "$ROOT/config/nginx/piko-edge.conf" "$OUT/conf.d/piko-edge.conf" "$LB_CIDR" <<'PY'
import re, sys
src, dst, cidr = sys.argv[1:4]
s = open(src).read()
ups = {"piko_k8": "piko-k8:8001", "piko_agent": "piko-agent:8001", "istio_gw": "gateway-sim:80", "ocsp": "ocsp-stub:8080"}
for name, addr in ups.items():
    s, n = re.subn(r"(?m)^upstream\s+%s\s*\{.*?\}" % name, "upstream %s { server %s; }" % (name, addr), s, flags=re.S)
    if n != 1:
        sys.exit("upstream %s not found exactly once" % name)
s = s.replace("<LB_CIDR>", cidr)
s = s.replace("/var/log/nginx/piko-edge.access.log", "/dev/stdout")
s += """
# ---- compose only: the legacy (shared-key) port. It must have no route to the gateway (E-13).
server {
    listen 8082;
    server_name _;
    access_log /dev/stdout piko_edge;
    location = /healthz { default_type text/plain; return 200 "ok\\n"; }
    location / { return 404; }
}
"""
for i, line in enumerate(s.splitlines(), 1):
    if not line.lstrip().startswith("#") and (re.search(r"<[A-Z_]+>", line) or "10.0.0." in line):
        sys.exit("unsubstituted placeholder on line %d: %s" % (i, line))
open(dst, "w").write(s)
PY
echo "edge config rendered in $OUT"
