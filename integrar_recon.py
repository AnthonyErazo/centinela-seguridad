"""Extensión offline del reporte del profesor; no ejecuta reconocimiento."""
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'app'))
from engine import import_recon

def main():
    ap=argparse.ArgumentParser(description='Analiza defensivamente un JSON de recon_framework sin contactar hosts.')
    ap.add_argument('reporte',type=Path)
    ap.add_argument('--out',type=Path,default=Path(__file__).resolve().parent/'evidencias'/'recon_analizado.json')
    args=ap.parse_args()
    if args.reporte.stat().st_size>2_000_000: ap.error('El archivo excede 2 MB')
    try: result=import_recon(json.loads(args.reporte.read_text(encoding='utf-8')))
    except (ValueError,TypeError,KeyError,AttributeError) as exc:ap.error(str(exc))
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    print(f"Hosts: {result['hosts']}; hallazgos: {len(result['findings'])}\nResultado: {args.out}")

if __name__=='__main__':main()
