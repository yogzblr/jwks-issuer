#!/bin/sh
# Behavioral test of piko-edge.conf against stub backends (needs nginx and python3).
# Usage: sh run.sh   (from this folder)  -- uses ports 18081, 19080-19102, 19999
set -e
D=$(mktemp -d); mkdir -p $D/snippets
cp ../snippets/* $D/snippets/
python3 - "$D" <<'PY'
import re,sys
d=sys.argv[1]
s=open('../piko-edge.conf').read()
s=s.replace('<LB_CIDR>','127.0.0.1').replace('listen 8081;','listen 18081;')
s=re.sub(r'server 10\.0\.0\.1\d:30101[^;]*;','server 127.0.0.1:19101;',s)
s=re.sub(r'server 10\.0\.0\.1\d:30102[^;]*;','server 127.0.0.1:19102;',s)
s=re.sub(r'server 10\.0\.0\.1\d:30080[^;]*;','server 127.0.0.1:19080;',s)
s=re.sub(r'server 10\.0\.0\.2\d:8080[^;]*;','server 127.0.0.1:19090;',s)
s=s.replace('/var/log/nginx/piko-edge.access.log',d+'/acc.log')
open(d+'/piko-edge.conf','w').write(s)
open(d+'/nginx.conf','w').write('pid %s/n.pid;\nerror_log %s/err.log;\nevents {}\nhttp { include %s/piko-edge.conf; }\n'%(d,d,d))
PY
nginx -t -p $D -c $D/nginx.conf
python3 stubs.py & SP=$!
nginx -p $D -c $D/nginx.conf; sleep 1
python3 t.py; R=$?
kill $SP; nginx -p $D -c $D/nginx.conf -s stop
exit $R
