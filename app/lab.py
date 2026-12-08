"""Servicio desechable propio, solo 127.0.0.1; nunca escanea otros destinos."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import urllib.request
import urllib.error
from urllib.parse import urlsplit

class Laboratory:
    def __init__(self):
        self.lock=threading.RLock()
        self.hardened=False
        self.blocked=False
        self.events=[]
        owner=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                path=urlsplit(self.path).path
                with owner.lock:
                    code=200
                    body='Laboratorio educativo. Datos ficticios.'
                    if path=='/login': code=401; body='Autenticación fallida de demostración'
                    elif path=='/.env':
                        code=403 if owner.hardened else 200
                        body='Acceso restringido' if owner.hardened else 'DEMO_ONLY=true\nNO_REAL_SECRETS=true'
                    elif path=='/private':
                        code=403 if owner.blocked else 200
                        body='Sesión de laboratorio contenida' if owner.blocked else 'Recurso de prueba'
                    elif path!='/': code=404; body='No encontrado'
                    owner.events.append({'at':time.time(),'path':path,'status':code})
                    owner.events=owner.events[-2000:]
                    self.send_response(code)
                    self.send_header('Content-Type','text/plain; charset=utf-8')
                    if owner.hardened:
                        self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'")
                        self.send_header('X-Content-Type-Options','nosniff')
                    self.end_headers(); self.wfile.write(body.encode())
        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.url=f'http://127.0.0.1:{self.server.server_port}'
        threading.Thread(target=self.server.serve_forever,daemon=True).start()

    def fetch(self,path):
        if path not in ('/','/.env','/login','/private'): raise ValueError('Ruta fuera de alcance')
        # URL fija, sin proxy y sin redirects a terceros.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args): raise ValueError('Redirección bloqueada')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        try: response=opener.open(self.url+path,timeout=3)
        except urllib.error.HTTPError as exc: response=exc
        with response:
            return {'status':response.code,'headers':dict(response.headers),'body':response.read(4096).decode('utf-8','replace')}

    def traffic(self,incident=False):
        with self.lock: self.events.clear()
        for path in (['/login']*12+['/.env']*5+['/']*5 if incident else ['/']*7+['/login']):
            self.fetch(path)

    def features(self):
        with self.lock:
            events=[e for e in self.events if e['at']>=time.time()-60]
        return [len(events),sum(e['status']==401 for e in events),sum(e['path']=='/.env' for e in events)]

    def close(self):
        self.server.shutdown(); self.server.server_close()
