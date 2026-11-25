"""Linux private-bind ownership contract for the Community metadata container."""
import hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import setup_community_rules as installer

class CommunityInstallerOwnershipTests(unittest.TestCase):
    def test_reuse_requires_rules_catalog_and_license_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'java').mkdir()
            files={'java/rule.yaml':b'rules: []', 'catalog.json':b'{}', 'LICENSE':b'license'}
            for name,data in files.items():(root/name).write_bytes(data)
            sha=lambda name:hashlib.sha256(files[name]).hexdigest()
            lock={'files':{'java/rule.yaml':sha('java/rule.yaml')},'catalog_sha256':sha('catalog.json'),'license_sha256':sha('LICENSE')}
            with patch.object(installer,'INSTALLED',root):
                self.assertTrue(installer.reusable(lock))
                for name in files:
                    (root/name).write_bytes(b'tampered')
                    self.assertFalse(installer.reusable(lock))
                    (root/name).write_bytes(files[name])

    def test_private_staging_is_read_as_owner_without_loosening_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';(source/'java').mkdir(parents=True)
            (source/'java/test.yaml').write_text('rules: []\n');(source/'LICENSE').write_text('fixture license')
            (root/'scripts').mkdir();(root/'scripts/community_metadata.py').write_text('fixture parser')
            catalog=b'{"rule_count":1,"rules":{},"version":"fixture"}\n'
            sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
            lock=dict(commit='a'*40,repository='fixture',selection='fixture',parser_image='fixture-image',files={'java/test.yaml':sha(source/'java/test.yaml')},patches=[],upstream_tests={},license_sha256=sha(source/'LICENSE'),catalog_sha256=hashlib.sha256(catalog).hexdigest())
            dest=root/'rules/community'
            def parser_container(args,**kwargs):
                readable='--user' in args and args[args.index('--user')+1]==f'{os.getuid()}:{os.getgid()}'
                return subprocess.CompletedProcess(args,0,stdout=catalog if readable else b'{"rule_count":0}',stderr=b'')
            with patch.object(installer,'ROOT',root),patch.object(installer,'INSTALLED',dest),patch.object(installer,'lock_data',return_value=lock),patch.object(installer.subprocess,'check_output',return_value='a'*40),patch.object(installer.subprocess,'run',side_effect=parser_container):
                try:installer.install(source)
                except ValueError as error:self.fail('Private rules unreadable by metadata container: '+str(error))
            self.assertEqual((dest/'catalog.json').read_bytes(),catalog)
            self.assertEqual(dest.stat().st_mode & 0o777,0o700)
