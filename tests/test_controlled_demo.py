import importlib.util,json,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('demo_check',ROOT/'lab/security-demo/application/check_demo.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ControlledDemoTests(unittest.TestCase):
    def test_missing_traps_are_failures_not_green(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for name,data in [('run',{'status':'complete'}),('semgrep',{'results':[]}),('trivy',{'Results':[]}),('gitleaks',[]),('dojo-import',{'status':'complete'})]:
                (p/(name+'.json')).write_text(json.dumps(data))
            result=m.check(p)
            self.assertEqual(result['status'],'failed')
            failed={c['id'] for c in result['checks'] if not c['passed']}
            self.assertTrue({'SQL-01','SQL-02','SQL-03','SQL-04','CMD-01','SECRET-01','SCA-01','FOUR-CASES-ONE-CATEGORY','HASH-01','XML-01','PATH-01','DESER-01','SECRET-AWS','SECRET-GITLAB','SECRET-SLACK','SECRET-STRIPE','SECRET-SENDGRID','SCA-02','SCA-03','SCA-04'}<=failed)
