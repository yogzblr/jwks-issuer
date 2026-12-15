import urllib.request, json
B='http://127.0.0.1:18081'
def ctl(p): return urllib.request.urlopen('http://127.0.0.1:19999'+p).read()
def call(path,method='POST',hdr=None,body=b'{}'):
    h={'X-LB-Client-Verify':'SUCCESS','X-LB-Client-Serial':'0A1B','X-LB-Client-Issuer':'CN=CA','X-LB-Client-Cert':'PEM%0A','X-LB-Client-IP':'203.0.113.9','Authorization':'Bearer pkc_x'}
    if hdr is not None:
        for k,v in hdr.items():
            if v is None: h.pop(k,None)
            else: h[k]=v
    r=urllib.request.Request(B+path,data=body if method=='POST' else None,method=method,headers=h)
    try:
        x=urllib.request.urlopen(r); return x.status,json.loads(x.read() or b'{}')
    except urllib.error.HTTPError as e: return e.code,None
ok=True
def chk(name,got,want):
    global ok
    good = got==want
    ok&=good; print(('PASS' if good else 'FAIL'),name,got if not good else '', '' if good else f'(want {want})')
ctl('/mode/good')
s,b=call('/proxy/k8/v1/token'); chk('token via gateway',s,200)
h=b['h']; chk('rewritten path to gateway',b['path'],'/proxy/k8/v1/token')
chk('cluster header from path',h.get('x-piko-cluster'),'k8')
chk('verify header forwarded',h.get('x-client-verify'),'SUCCESS')
chk('real ip forwarded',h.get('x-real-ip'),'203.0.113.9')
chk('authorization passed',h.get('authorization'),'Bearer pkc_x')
chk('host header',h.get('host'),'piko-edge.internal')
s,b=call('/proxy/agent/v1/enroll'); chk('agent enroll',(s,b['h']['x-piko-cluster']),(200,'agent'))
s,b=call('/proxy/k8/v1/token',hdr={'X-Piko-Cluster':'agent'}); chk('client cluster header ignored',b['h']['x-piko-cluster'],'k8')
s,b=call('/proxy/k8/v1/token',hdr={'X-Client-Verify':'FORGED'}); chk('client X-Client-Verify cannot override (LB value used)',b['h']['x-client-verify'],'SUCCESS')
s,_=call('/proxy/k8/v1/token',hdr={'X-LB-Client-Verify':'FAILED'}); chk('LB verify failed',s,403)
s,_=call('/proxy/k8/v1/token',hdr={'X-LB-Client-Verify':None}); chk('missing verify',s,403)
s,_=call('/proxy/k8/v1/token',hdr={'X-LB-Client-Serial':None}); chk('missing serial',s,403)
s,_=call('/proxy/k8/v1/token',hdr={'X-LB-Client-Issuer':None}); chk('missing issuer',s,403)
s,_=call('/proxy/k8/v1/token',hdr={'X-Piko-Tenant-Id':'Bad Tenant!'}); chk('bad tenant format',s,400)
s,_=call('/proxy/k8/v1/token',hdr={'X-Piko-Tenant-Id':'acme-1'}); chk('good tenant',s,200)
s,_=call('/proxy/k8/v1/token',hdr={'X-Piko-Endpoint-Id':'a b'}); chk('bad endpoint format',s,400)
s,_=call('/proxy/k8/v1/token',method='GET'); chk('GET on token refused',s,403)
s,_=call('/proxy/k8/v1/admin'); chk('unknown path under cluster goes to Piko (not gateway)',s,200)
s,b=call('/proxy/k8/piko/v1/upstream/ep1',method='GET'); chk('tunnel path stripped',(s,b['path']),(200,'/piko/v1/upstream/ep1'))
chk('identity headers not sent to Piko',(b['h'].get('x-client-cert'),b['h'].get('x-client-verify')),(None,None))
s,_=call('/other'); chk('unknown path 404',s,404)
ctl('/mode/revoked'); s,_=call('/proxy/k8/v1/token'); chk('OCSP revoked -> 403',s,403)
s,_=call('/proxy/k8/piko/v1/upstream/ep1',method='GET'); chk('OCSP revoked blocks tunnel too',s,403)
ctl('/mode/err'); s,_=call('/proxy/k8/v1/token'); chk('OCSP error fails closed',s in(500,502,503,403),True)
ctl('/mode/good')
ctl('/clear'); call('/proxy/k8/v1/token'); lg=json.loads(ctl('/log'))
oc=[x for x in lg if x[0]=='ocsp']; chk('OCSP got issuer and serial',(oc[0][1],oc[0][2]),('CN=CA','0A1B'))
print('ALL PASS' if ok else 'SOME FAILED')
