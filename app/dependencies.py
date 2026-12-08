"""SCA offline de manifiestos JSON: no instala paquetes ni ejecuta scripts."""
import hashlib
import json
import re
from pathlib import Path

BASE=Path(__file__).resolve().parents[1]/'casos_publicos'
RULES=[
    ('jsonwebtoken','4.2.2','GHSA-c7hr-j4mj-j2w6','Crítica','Omisión de verificación de tokens'),
    ('sanitize-html','1.4.3','GHSA-3j7m-hmh3-9jmp','Media','Saneamiento HTML incompleto / XSS'),
    ('express','4.19.2','GHSA-rv95-896h-c2vc','Media','Redirección abierta con URL malformada')]

def version(s):
    return tuple(map(int,s.split('.'))) if isinstance(s,str) and re.fullmatch(r'\d+\.\d+\.\d+',s) else None

def audit_manifest(data,source=None):
    if not isinstance(data,dict): raise ValueError('El manifiesto debe ser un objeto JSON')
    entries=[]
    if isinstance(data.get('packages'),dict):
        for path,item in data['packages'].items():
            if path and 'node_modules/' in path and isinstance(item,dict):
                entries.append((path.rsplit('node_modules/',1)[-1],item.get('version'),path))
    elif isinstance(data.get('dependencies'),dict):
        def walk(deps,prefix='',depth=0):
            if depth>25: raise ValueError('Manifiesto demasiado anidado')
            for name,item in deps.items():
                entries.append((name,item.get('version') if isinstance(item,dict) else item,prefix+name))
                if isinstance(item,dict) and isinstance(item.get('dependencies'),dict):walk(item['dependencies'],prefix+name+'/',depth+1)
        walk(data['dependencies'])
    else: raise ValueError('Se espera package.json o package-lock.json con dependencias')
    if len(entries)>20000: raise ValueError('Demasiadas dependencias')
    findings=[]; covered=0; matched_packages=set()
    for name,declared,path in entries:
        if not isinstance(declared,str):continue
        for pkg,fixed,ghsa,severity,title in RULES:
            if name!=pkg:continue
            covered+=1; matched_packages.add(pkg)
            parsed=version(declared)
            # Express 5 prereleases: no inferir vulnerabilidad con parser limitado.
            if parsed is not None and (name!='express' or parsed[0]<5):
                if parsed>=version(fixed):continue
                status='Versión declarada afectada'; certain=True
            elif parsed is not None:continue
            else: status='Rango sin resolver: requiere lockfile'; certain=False
            advisory=json.loads((BASE/(ghsa+'.json')).read_text(encoding='utf-8'))
            findings.append({'package':pkg,'version':declared,'path':path,'fixed':fixed,'id':ghsa,
                'cve':next((x for x in advisory.get('aliases',[]) if x.startswith('CVE-')),ghsa),
                'title':title,'severity':severity if certain else 'Por verificar','status':status,'confirmed_version':certain,
                'source':'https://github.com/advisories/'+ghsa,
                'action':f'Para este aviso, la primera corrección es {fixed}. Seleccionar una versión mantenida, revisar otros avisos y probar compatibilidad.',
                'limitation':'Coincidencia de versión; no prueba explotación ni instalación en este equipo.'})
    findings.sort(key=lambda f:({'Crítica':0,'Alta':1,'Media':2,'Por verificar':3}.get(f['severity'],4),f['package']))
    return {'name':str(data.get('name','Proyecto importado')),'version':str(data.get('version','')),
        'source':source or {'type':'Archivo JSON importado por el usuario'},'dependencies':len(entries),'covered':covered,
        'catalog_size':len(RULES),'findings':findings,'confirmed':sum(f['confirmed_version'] for f in findings),
        'unresolved':sum(not f['confirmed_version'] for f in findings),
        'coverage_note':'Catálogo educativo de 3 avisos. Ausencia de hallazgos no equivale a proyecto seguro.',
        'response_plan':None}

def public_case():
    raw=(BASE/'juice_shop_v12_package.json').read_bytes()
    meta=json.loads((BASE/'procedencia.json').read_text(encoding='utf-8'))
    if hashlib.sha256(raw).hexdigest()!=meta['sha256']: raise ValueError('La copia pública no coincide con su hash de procedencia')
    return audit_manifest(json.loads(raw),meta)
