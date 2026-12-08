import json
import tempfile
import unittest
from pathlib import Path
from engine import Engine, digest, import_recon
from model import GaussianNB, dataset, metrics
from dependencies import public_case, audit_manifest

class SystemTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.engine=Engine(self.temp.name)
    def tearDown(self): self.engine.close(); self.temp.cleanup()

    def test_detection_containment_recovery(self):
        e=self.engine
        self.assertEqual(len(e.scan()),3)
        self.assertEqual(e.lab.fetch('/private')['status'],200)
        self.assertLess(e.scenario('normal')['score'],.9)
        self.assertEqual(len(e.incidents),0)
        self.assertGreaterEqual(e.scenario('incident')['score'],.9)
        self.assertEqual(e.lab.fetch('/private')['status'],403)
        self.assertEqual(e.lab.fetch('/.env')['status'],403)
        self.assertEqual(e.findings,[])
        e.scenario('incident')
        self.assertEqual(len(e.incidents),1)
        e.recover()
        self.assertEqual(e.lab.fetch('/private')['status'],200)
        self.assertEqual(e.lab.fetch('/.env')['status'],403)
        self.assertEqual(e.incidents[0]['status'],'Recuperado')
        e.reset(); self.assertEqual(len(e.scan()),3)

    def test_chain_and_persistence(self):
        e=self.engine; e.scan(); e.scenario('incident')
        mutable={'status':'original'}; e.record('prueba_copia',mutable)
        mutable['status']='cambio'; e.save()
        self.assertEqual(e.audit[-1]['data']['status'],'original')
        previous='0'*64
        for a in e.audit:
            self.assertEqual(a['previous'],previous)
            self.assertEqual(digest({k:v for k,v in a.items() if k!='hash'}),a['hash'])
            previous=a['hash']
        saved=json.loads((e.out/'reporte.json').read_text(encoding='utf-8'))
        self.assertEqual(saved['audit'],e.audit)

    def test_scope_and_routes(self):
        for path in ['http://example.com','//example.com','/../secret','/other']:
            with self.assertRaises(ValueError): self.engine.lab.fetch(path)
        self.assertTrue(self.engine.lab.url.startswith('http://127.0.0.1:'))

    def test_import_contract(self):
        report=json.loads((Path(__file__).parents[1]/'ejemplo_recon_sintetico.json').read_text(encoding='utf-8'))
        result=import_recon(report)
        self.assertEqual(len(result['findings']),3)
        self.assertIn('Potencial',result['findings'][0]['status'])
        report['phases']['per_host']['192.168.56.101']['services'][0]['version']='3.0.5'
        self.assertEqual(len(import_recon(report)['findings']),2)
        for bad in [{},[],{'phases':{}},{'phases':{'per_host':[]}}]:
            with self.assertRaises(ValueError): import_recon(bad)

    def test_model_reproducibility(self):
        a=GaussianNB().fit(dataset(42)); b=GaussianNB().fit(dataset(42))
        self.assertEqual(a.params,b.params)
        self.assertLess(a.score([8,1,0]),.9)
        self.assertGreaterEqual(a.score([22,12,5]),.9)
        result=metrics([([0,0,0],0),([1,1,1],1)],lambda x:x[0]==1)
        self.assertEqual(result['f1'],1)

    def test_real_public_case(self):
        result=public_case()
        self.assertEqual(result['confirmed'],2)
        self.assertEqual(result['unresolved'],1)
        self.assertEqual(result['source']['commit_prefix'],'3916335')
        for name,fixed in [('jsonwebtoken','4.2.2'),('sanitize-html','1.4.3'),('express','4.19.2')]:
            self.assertEqual(audit_manifest({'dependencies':{name:fixed}})['findings'],[])
        self.assertEqual(audit_manifest({'dependencies':{'express':'^4.17.1'}})['confirmed'],0)
        self.assertEqual(audit_manifest({'packages':{'node_modules/express':{'version':'4.17.1'}}})['confirmed'],1)

if __name__=='__main__': unittest.main(verbosity=2)
