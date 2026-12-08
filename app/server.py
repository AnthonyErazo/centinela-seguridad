"""Panel web local. Python 3.10+, únicamente biblioteca estándar."""
import argparse
import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from engine import Engine, import_recon
from dependencies import audit_manifest, public_case

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--port',type=int,default=8765)
    ap.add_argument('--no-browser',action='store_true')
    args=ap.parse_args()
    session=__import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S')+'_'+secrets.token_hex(3)
    engine=Engine(Path(__file__).resolve().parents[1]/'sesiones'/session)
    token=secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,data,code=200,kind='application/json; charset=utf-8'):
            content=json.dumps(data,ensure_ascii=False).encode() if not isinstance(data,bytes) else data
            self.send_response(code); self.send_header('Content-Type',kind)
            self.send_header('Content-Length',str(len(content)))
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers(); self.wfile.write(content)
        def allowed(self):
            return self.headers.get('Host')==f'127.0.0.1:{self.server.server_port}'
        def do_GET(self):
            if not self.allowed(): return self.send({'error':'Host no autorizado'},403)
            if self.path=='/':
                page=Path(__file__).with_name('index.html').read_text(encoding='utf-8').replace('__TOKEN__',token)
                return self.send(page.encode(),kind='text/html; charset=utf-8')
            if self.path=='/api/state': return self.send(engine.snapshot())
            if self.path=='/api/export':
                return self.send(engine.snapshot())
            return self.send({'error':'No encontrado'},404)
        def do_POST(self):
            if not self.allowed() or self.headers.get('X-Session-Token')!=token:
                return self.send({'error':'Sesión no autorizada'},403)
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<=length<=2_000_000: return self.send({'error':'Máximo 2 MB'},413)
                payload=json.loads(self.rfile.read(length) or b'{}')
                if self.path=='/api/scan': engine.scan()
                elif self.path=='/api/normal': engine.scenario('normal')
                elif self.path=='/api/incident': engine.scenario('incident')
                elif self.path=='/api/recover': engine.recover()
                elif self.path=='/api/reset': engine.reset()
                elif self.path=='/api/import':
                    engine.imported=import_recon(payload)
                    engine.record('importacion_offline',engine.imported); engine.save()
                elif self.path=='/api/public-case':
                    engine.dependency_audit=public_case()
                    engine.record('auditoria_caso_publico',engine.dependency_audit); engine.save()
                elif self.path=='/api/manifest':
                    engine.dependency_audit=audit_manifest(payload)
                    engine.record('auditoria_manifiesto_importado',engine.dependency_audit); engine.save()
                elif self.path=='/api/plan':
                    audit=engine.dependency_audit
                    if not audit: raise ValueError('Primero analiza un manifiesto')
                    if not audit['response_plan']:
                        audit['response_plan']={'id':'VULN-001','status':'Pendiente de revisión humana','scope':'Solo plan local; no modifica repositorios ni instala dependencias',
                          'steps':['Abrir caso y preservar manifiesto y avisos','Priorizar versiones afectadas; resolver rangos con lockfile','Revisar alcance de uso y exposición del componente','Actualizar en rama aislada y ejecutar pruebas de compatibilidad','Reauditar y cerrar con evidencia'],
                          'items':[{'package':f['package'],'version':f['version'],'advisory':f['id'],'status':f['status'],'action':f['action']} for f in audit['findings']]}
                        engine.record('plan_respuesta_dependencias',audit['response_plan']);engine.save()
                else: return self.send({'error':'Ruta no encontrada'},404)
                self.send(engine.snapshot())
            except (ValueError,TypeError,KeyError,AttributeError) as e: self.send({'error':str(e)},400)
            except Exception as e: self.send({'error':f'Operación fallida: {type(e).__name__}: {e}'},500)
    try: server=HTTPServer(('127.0.0.1',args.port),Handler)
    except OSError:
        engine.close(); raise SystemExit('Puerto ocupado. Cierra la otra instancia o usa --port 8766.')
    url=f'http://127.0.0.1:{server.server_port}'
    print(f'IA DEFENSIVA | {url}\nEvidencias: {engine.out}\nCtrl+C para cerrar.',flush=True)
    if not args.no_browser: threading.Timer(.8,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close(); engine.close()

if __name__=='__main__': main()

