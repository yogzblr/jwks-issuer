import http.server, threading, json, sys
log=[]
OCSP={'mode':'good'}
def mk(port,name):
    class H(http.server.BaseHTTPRequestHandler):
        def _do(self):
            n=int(self.headers.get('Content-Length') or 0)
            if n: self.rfile.read(n)
            if name=='ocsp':
                m=OCSP['mode']
                code={'good':200,'revoked':403,'err':503}[m]
                self.send_response(code); self.send_header('Content-Length','0'); self.end_headers()
                log.append(('ocsp',self.headers.get('X-Client-Issuer'),self.headers.get('X-Client-Serial')));return
            hd={k.lower():v for k,v in self.headers.items()}
            log.append((name,self.path,hd))
            b=json.dumps({'path':self.path,'h':hd}).encode()
            self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
        do_GET=do_POST=_do
        def log_message(self,*a): pass
    s=http.server.ThreadingHTTPServer(('127.0.0.1',port),H)
    threading.Thread(target=s.serve_forever,daemon=True).start()
for p,n in [(19101,'piko_k8'),(19102,'piko_agent'),(19080,'gateway'),(19090,'ocsp')]: mk(p,n)
# control server
class C(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith('/mode/'): OCSP['mode']=self.path.split('/')[2]; out=b'ok'
        elif self.path=='/log': out=json.dumps(log).encode()
        elif self.path=='/clear': log.clear(); out=b'ok'
        else: out=b'?'
        self.send_response(200); self.send_header('Content-Length',str(len(out))); self.end_headers(); self.wfile.write(out)
    def log_message(self,*a): pass
http.server.ThreadingHTTPServer(('127.0.0.1',19999),C).serve_forever()
