import importlib.util,tempfile,unittest
from pathlib import Path
P=Path(__file__).resolve().parents[1]/'lab/security-demo/push.py'
s=importlib.util.spec_from_file_location('demo_push',P);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


class DemoPushTests(unittest.TestCase):
    def test_plan_changes_only_application_and_does_not_write(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);src=root/'application';dst=root/'checkout';src.mkdir();dst.mkdir()
            (src/'A.java').write_text('new');(dst/'A.java').write_text('old')
            (src/'target').mkdir();(src/'target/build.class').write_text('exclude')
            self.assertEqual([(a.name,b.name) for a,b in m.plan(src,dst)],[('A.java','A.java')])
            self.assertEqual((dst/'A.java').read_text(),'old')

    def test_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'A.java').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError):m.plan(p,p/'out')

    def test_only_demo_feature_branches_can_be_pushed(self):
        self.assertEqual(m.validate_branch('demo/audit-fix'),'demo/audit-fix')
        for name in ['main','master','other/fix','demo/../main','demo/fix main','demo/x.lock']:
            with self.assertRaises(ValueError):m.validate_branch(name)

    def test_push_targets_feature_branch_not_main(self):
        args=m.push_args('http://127.0.0.1/repo.git','demo/audit-fix')
        self.assertIn('HEAD:refs/heads/demo/audit-fix',args)
        self.assertNotIn('HEAD:refs/heads/main',args)
        self.assertNotIn('--force',args)

    def test_merged_branch_is_detected_as_behind_main(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            def run(*a):return subprocess.run(['git','-C',str(p),*a],check=True,capture_output=True,text=True)
            run('init','-b','main');run('config','user.name','Test');run('config','user.email','test@example.invalid')
            (p/'A').write_text('base');run('add','.');run('commit','-m','base')
            run('checkout','-b','demo/first');(p/'A').write_text('fix');run('commit','-am','fix')
            run('checkout','main');run('merge','--no-ff','demo/first','-m','merge')
            run('checkout','demo/first');run('fetch','.', 'main')
            self.assertEqual(m.base_relation(p),'behind')
            run('checkout','-b','demo/second','FETCH_HEAD')
            self.assertEqual(m.base_relation(p),'equal')

    def test_existing_mr_is_reused_without_creation(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        calls=[]
        def api(method,path,payload=None):
            calls.append(method);return [{'web_url':'existing'}]
        with patch.dict('sys.modules',{'provision':SimpleNamespace(api=api)}):
            self.assertEqual(m.merge_request(4,'demo/fix','Fix')['web_url'],'existing')
        self.assertEqual(calls,['GET'])

    def test_transient_creation_failure_is_retried_without_duplicate(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from urllib.error import HTTPError
        calls=[]
        def api(method,path,payload=None):
            calls.append(method)
            if method=='GET':return []
            if calls.count('POST')==1:raise HTTPError('http://localhost',400,'branch not ready',{},None)
            return {'web_url':'created'}
        with patch.dict('sys.modules',{'provision':SimpleNamespace(api=api)}),patch('time.sleep'):
            self.assertEqual(m.merge_request(4,'demo/fix','Fix')['web_url'],'created')
        self.assertEqual(calls,['GET','POST','GET','POST'])

    def test_mr_opens_in_browser_without_republishing(self):
        from unittest.mock import patch
        with patch('webbrowser.open',return_value=True) as browser:
            m.show_mr('http://127.0.0.1:8929/root/securecode-security-demo/-/merge_requests/2')
            browser.assert_called_once_with('http://127.0.0.1:8929/root/securecode-security-demo/-/merge_requests/2',new=2)

    def test_browser_can_be_disabled(self):
        from unittest.mock import patch
        with patch('webbrowser.open') as browser:
            m.show_mr('http://127.0.0.1:8929/root/securecode-security-demo/-/merge_requests/2',False)
            browser.assert_not_called()
