"""Reproduce la evaluación y guarda evidencia real del laboratorio local."""
import json
from pathlib import Path
from engine import Engine, import_recon
from dependencies import public_case

def main():
    out=Path(__file__).resolve().parents[1]/'evidencias'
    e=Engine(out)
    try:
        before=e.scan()
        normal=e.scenario('normal')
        incident=e.scenario('incident')
        after=list(e.findings)
        contained=e.lab.fetch('/private')['status']
        e.recover()
        recovered=e.lab.fetch('/private')['status']
        e.imported=import_recon(json.loads((out.parent/'ejemplo_recon_sintetico.json').read_text(encoding='utf-8')))
        e.dependency_audit=public_case()
        e.record('auditoria_caso_publico',e.dependency_audit)
        e.record('importacion_offline_ejemplo',e.imported); e.save()
        summary={'before_findings':len(before),'after_findings':len(after),'normal_score':normal['score'],
                 'incident_score':incident['score'],'contained_http':contained,'recovered_http':recovered,
                 'containment_ms':e.incidents[0]['containment_ms'],'evaluation':e.evaluation,'public_case':e.dependency_audit,
                 'source':'Ejecución HTTP real en loopback; tráfico y datos sintéticos; importación de fixture sintético'}
        (out/'resumen_validacion.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
        print(json.dumps(summary,indent=2,ensure_ascii=False))
    finally:e.close()

if __name__=='__main__':main()
