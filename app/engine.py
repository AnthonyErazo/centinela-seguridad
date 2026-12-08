"""Reconocimiento -> hallazgos -> IA -> playbook -> verificación -> evidencia."""
from pathlib import Path
import datetime
import hashlib
import json
import time
from model import train
from lab import Laboratory

def timestamp(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def digest(data): return hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()

def import_recon(report):
    if not isinstance(report,dict) or not isinstance(report.get('phases'),dict):
        raise ValueError('Se espera reporte.json del coordinador: phases.per_host')
    hosts=report['phases'].get('per_host')
    if not isinstance(hosts,dict): raise ValueError('phases.per_host debe ser un objeto')
    findings=[]
    for host,data in hosts.items():
        if not isinstance(data,dict): raise ValueError('Datos de host inválidos')
        for service in data.get('services',[]):
            if not isinstance(service,dict): raise ValueError('Servicio inválido')
            product=str(service.get('product','')).lower()
            if product=='vsftpd' and str(service.get('version'))=='2.3.4':
                findings.append(dict(host=host,id='CVE-2011-2523',severity='Alta',status='Potencial: requiere validar procedencia del binario',evidence='vsftpd 2.3.4; solo distribuciones comprometidas del 30/06 al 03/07 de 2011',action='Verificar paquete y sustituirlo desde fuente confiable; sin explotación',source='https://nvd.nist.gov/vuln/detail/CVE-2011-2523'))
            if service.get('service')=='telnet':
                findings.append(dict(host=host,id='TELNET',severity='Media',status='Revisión manual',evidence='Servicio identificado como telnet',action='Validar uso y migrar a SSH',source='Inventario importado'))
        for scheme,web in data.get('web',{}).items():
            for p in web.get('interesting_paths',[]):
                if p.get('path') in ('/.env','/.git/HEAD') and 200<=p.get('status',0)<300:
                    findings.append(dict(host=host,id='RUTA-SENSIBLE',severity='Alta',status='Potencial: HEAD no confirma contenido',evidence=f"{scheme} {p['path']} HTTP {p['status']}",action='Validar falso positivo y denegar publicación',source='Reporte del profesor'))
    return {'hosts':len(hosts),'findings':findings,'failed_agents':[a.get('error') for a in report.get('agent_runs',[]) if not a.get('ok')],
            'notice':'Análisis offline. No contacta hosts ni aplica cambios. Catálogo CVE limitado a una firma educativa.'}

class Engine:
    def __init__(self,out):
        self.out=Path(out); self.out.mkdir(parents=True,exist_ok=True)
        self.model,self.evaluation=train(self.out)
        self.lab=Laboratory()
        self.findings=[]; self.incidents=[]; self.audit=[]; self.imported=None
        self.phase='Preparado'; self.last_classification=None; self.dependency_audit=None; self.scanned=False
        self.record('inicio',{'target':self.lab.url,'scope':'Servicio propio en loopback'})
        self.save()

    def record(self,action,data):
        entry={'seq':len(self.audit)+1,'at':timestamp(),'action':action,'data':json.loads(json.dumps(data)),
               'previous':self.audit[-1]['hash'] if self.audit else '0'*64}
        entry['hash']=digest(entry); self.audit.append(entry)

    def scan(self):
        root=self.lab.fetch('/'); env=self.lab.fetch('/.env'); findings=[]
        headers={k.lower():v for k,v in root['headers'].items()}
        for key,title in [('content-security-policy','Falta Content-Security-Policy'),('x-content-type-options','Falta X-Content-Type-Options')]:
            if key not in headers:
                findings.append({'id':key,'severity':'Media','title':title,'evidence':f'GET / -> {root["status"]}, cabecera ausente','action':'Aplicar cabecera al laboratorio'})
        if env['status']==200 and 'DEMO_ONLY=true' in env['body']:
            findings.append({'id':'exposed-config','severity':'Alta','title':'Archivo de configuración de prueba expuesto','evidence':'GET /.env -> 200 y marcador ficticio confirmado','action':'Denegar /.env'})
        self.findings=findings
        self.scanned=True
        self.record('deteccion',{'findings':findings,'target':self.lab.url})
        self.save(); return findings

    def analyze(self):
        x=self.lab.features(); score=self.model.score(x)
        result={'features':x,'score':score,'threshold':.9,'label':'Incidente probable' if score>=.9 else 'Actividad normal',
                'warning':'Puntuación de modelo sintético; no es probabilidad calibrada de ataque real.'}
        self.last_classification=result
        self.record('clasificacion',result)
        if score>=.9:
            active=next((i for i in self.incidents if i['status']=='Contenido'),None)
            if active is None:
                incident={'id':f'INC-{len(self.incidents)+1:03d}','at':timestamp(),'status':'Abierto','classification':result,'events':list(self.lab.events)}
                self.incidents.append(incident)
                self.record('incidente_abierto',{'id':incident['id']})
                before={'hardened':self.lab.hardened,'blocked':self.lab.blocked}
                self.record('respaldo_previo',before)
                started=time.perf_counter()
                with self.lab.lock:
                    self.lab.hardened=True; self.lab.blocked=True
                verified=self.lab.fetch('/private')['status']==403 and self.lab.fetch('/.env')['status']==403
                incident.update(status='Contenido' if verified else 'Falló verificación',previous=before,verified=verified,containment_ms=round((time.perf_counter()-started)*1000,3))
                self.phase='Contenido'
                self.record('playbook_local',{'id':incident['id'],'verified':verified,'changes':['cabeceras','denegar /.env','contener /private'],'containment_ms':incident['containment_ms']})
                self.scan()
            else: self.record('duplicado_omitido',{'id':active['id']})
        self.save(); return result

    def scenario(self,kind):
        if kind not in ('normal','incident'): raise ValueError('Escenario inválido')
        self.lab.traffic(kind=='incident'); return self.analyze()

    def recover(self):
        if not any(i['status']=='Contenido' for i in self.incidents): raise ValueError('No hay incidente contenido')
        with self.lab.lock: self.lab.blocked=False; self.lab.events.clear()
        verified=self.lab.fetch('/private')['status']==200
        for i in self.incidents:
            if i['status']=='Contenido': i.update(status='Recuperado' if verified else 'Error de recuperación',recovery_verified=verified)
        self.phase='Recuperado'
        self.record('recuperacion',{'verified':verified,'hardening_preserved':self.lab.hardened})
        self.save()

    def reset(self):
        with self.lab.lock:
            self.lab.blocked=False; self.lab.hardened=False; self.lab.events.clear()
        for i in self.incidents:
            if i['status']=='Contenido': i['status']='Cerrado por reinicio de laboratorio'
        self.phase='Preparado'; self.findings=[]; self.last_classification=None; self.scanned=False
        self.record('reinicio_laboratorio',{'warning':'Restaura configuración vulnerable ficticia solo en loopback'})
        self.save()

    def snapshot(self):
        return {'phase':self.phase,'target':self.lab.url,'findings':self.findings,'incidents':self.incidents,'scanned':self.scanned,
                'classification':self.last_classification,'evaluation':self.evaluation,'audit':self.audit,
                'imported':self.imported,'dependency_audit':self.dependency_audit,'hardened':self.lab.hardened,'blocked':self.lab.blocked}

    def save(self):
        data=self.snapshot()
        temp=self.out/'reporte.tmp'
        temp.write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')
        temp.replace(self.out/'reporte.json')
        (self.out/'evaluacion.json').write_text(json.dumps(self.evaluation,indent=2,ensure_ascii=False),encoding='utf-8')

    def close(self): self.lab.close()
