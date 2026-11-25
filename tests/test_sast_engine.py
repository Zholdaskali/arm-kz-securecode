"""Migration boundaries: flags, engine identity, and fail-closed report handling."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from language_profiles import semgrep_arguments
from gate_exceptions import identify
from run_scan import run_one

class OpenGrepMigrationTests(unittest.TestCase):
    def test_default_scan_enables_intrafile_with_bounded_memory(self):
        args = semgrep_arguments(['java'])
        self.assertIn('--taint-intrafile', args)
        self.assertEqual(args[args.index('--max-memory')+1], '1024')
        self.assertNotIn('--enable-interfile', args)
        self.assertNotIn('--metrics=off', args)

    def test_engine_change_invalidates_previous_finding_exception(self):
        row = dict(check_id='rules.community.java.test', path='/src/App.java', start=dict(line=1))
        manifest = dict(finding_file_sha256={'App.java':'a'*64}, rules_sha256='b'*64)
        previous = identify(row, manifest, 'project', 'main')['fingerprint']
        current = identify(row, dict(manifest, sast_engine=dict(name='opengrep',version='2.0.0',mode='intrafile')), 'project', 'main')['fingerprint']
        self.assertNotEqual(previous, current)

    def test_wrong_engine_version_cannot_be_reported_as_complete(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)
            (p/'semgrep.json').write_text(json.dumps(dict(version='1.184.0',results=[],errors=[],paths={'scanned':['/src/App.java']})))
            with patch('run_scan.compose', return_value=subprocess.CompletedProcess([],0)), patch('run_scan.subprocess.run'):
                result=run_one('semgrep', {'SCAN_LANGUAGES':'["java"]'},p,'wrong-engine',10)
            self.assertEqual(result['status'],'technical_error')

    def test_partial_parsing_cannot_be_reported_as_complete_even_with_exit_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)
            (p/'semgrep.json').write_text(json.dumps(dict(version='2.0.0',results=[],errors=[{'type':'PartialParsing'}],paths={'scanned':['/src/App.java']})))
            with patch('run_scan.compose', return_value=subprocess.CompletedProcess([],0)), patch('run_scan.subprocess.run'):
                result=run_one('semgrep', {'SCAN_LANGUAGES':'["java"]'},p,'partial',10)
            self.assertEqual(result['status'],'technical_error')

    def test_complete_opengrep_report_records_actual_engine(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)
            (p/'semgrep.json').write_text(json.dumps(dict(version='2.0.0',results=[],errors=[],paths={'scanned':['/src/App.java']})))
            with patch('run_scan.compose', return_value=subprocess.CompletedProcess([],0)), patch('run_scan.subprocess.run'):
                result=run_one('semgrep', {'SCAN_LANGUAGES':'["java"]'},p,'complete',10)
            self.assertEqual(result['status'],'complete')
            self.assertEqual(result.get('engine',{}).get('name'),'opengrep')


class BinaryVerificationTests(unittest.TestCase):
    def verifier(self):
        import importlib.util
        self.assertIsNotNone(importlib.util.find_spec('setup_opengrep'), 'Missing verified OpenGrep installer')
        from setup_opengrep import verify_binary
        return verify_binary

    def test_corrupt_download_is_rejected(self):
        verify=self.verifier()
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'binary';p.write_bytes(b'corrupt')
            with self.assertRaises(ValueError):verify(p,'a'*64)

    def test_valid_bytes_are_accepted(self):
        import hashlib
        verify=self.verifier()
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'binary';p.write_bytes(b'fixture')
            self.assertEqual(verify(p,hashlib.sha256(b'fixture').hexdigest()),p)

    def test_symlink_is_rejected_even_with_matching_digest(self):
        import hashlib
        verify=self.verifier()
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'binary';p.write_bytes(b'fixture');link=Path(folder)/'link';link.symlink_to(p)
            with self.assertRaises(ValueError):verify(link,hashlib.sha256(b'fixture').hexdigest())

class KnownRegressionTests(unittest.TestCase):
    def assess(self, raw, cases, source, known):
        import test_community_regressions as regression
        assess=getattr(regression,'assess_cases',None)
        self.assertTrue(callable(assess),'Missing explicit known-limitations regression reporting')
        return assess(raw,cases,source,known)

    def test_known_miss_stays_counted_and_is_visibly_degraded(self):
        import hashlib
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);(p/'Unsafe.java').write_text('fixture')
            result=self.assess({'results':[]},[dict(file='Unsafe.java',rule='sql',unsafe=True)],p,{'Unsafe.java':hashlib.sha256(b'fixture').hexdigest()})
            self.assertEqual(result['counts']['fn'],1)
            self.assertEqual(result['status'],'known_limitations')
            self.assertFalse(result['failed'])

    def test_unknown_miss_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            result=self.assess({'results':[]},[dict(file='Unsafe.java',rule='sql',unsafe=True)],Path(folder),{})
            self.assertTrue(result['failed'])
            self.assertEqual(result['unexpected_misses'],['Unsafe.java'])

    def test_changed_fixture_cannot_reuse_known_miss(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);(p/'Unsafe.java').write_text('changed')
            result=self.assess({'results':[]},[dict(file='Unsafe.java',rule='sql',unsafe=True)],p,{'Unsafe.java':'a'*64})
            self.assertTrue(result['failed'])

    def test_false_positive_still_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            raw={'results':[dict(check_id='sql',path='/src/Safe.java')]}
            result=self.assess(raw,[dict(file='Safe.java',rule='sql',unsafe=False)],Path(folder),{})
            self.assertTrue(result['failed'])
            self.assertEqual(result['counts']['fp'],1)

class ReviewedEnginePolicyTests(unittest.TestCase):
    def test_reviewed_gate_rejects_unvalidated_engine_revision(self):
        from test_reviewed_gate import ReviewedGateTests
        from ci_gate import evaluate
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);ReviewedGateTests().fixture(p,'rules.community.java.lang.security.audit.crypto.des-is-deprecated','WARNING')
            m=json.loads((p/'run.json').read_text());m['sast_engine']=dict(name='opengrep',version='2.0.1',mode='intrafile');(p/'run.json').write_text(json.dumps(m))
            with self.assertRaises(ValueError):evaluate(p,'reviewed')

class PartialAnalysisDiagnosticsTests(unittest.TestCase):
    def test_nonzero_partial_scan_keeps_safe_error_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);(p/'semgrep.json').write_text(json.dumps(dict(version='2.0.0',results=[],errors=[{'type':['PartialParsing',[]],'message':'PRIVATE SOURCE'}],paths={'scanned':['/src/App.java']})))
            with patch('run_scan.compose',return_value=subprocess.CompletedProcess([],3)),patch('run_scan.subprocess.run'):
                result=run_one('semgrep',{'SCAN_LANGUAGES':'["java"]'},p,'partial-diagnostic',10)
            self.assertEqual(result['status'],'technical_error')
            self.assertEqual(result.get('error_types'),{'PartialParsing':1})
            self.assertNotIn('PRIVATE SOURCE',json.dumps(result))

class DojoEngineIdentityTests(unittest.TestCase):
    def test_new_dojo_test_names_actual_engine_and_keeps_native_parser(self):
        from test_dojo_import import DojoImportTests
        from sast_engine import descriptor
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);helper=DojoImportTests();helper.fixture(p)
            m=json.loads((p/'run.json').read_text());m['sast_engine']=descriptor();(p/'run.json').write_text(json.dumps(m))
            result=helper.plan(p);self.assertEqual(result.returncode,0,result.stderr)
            payload=json.loads(result.stdout)['payloads'][0]
            self.assertTrue(payload['test_title'].startswith('opengrep / '),payload['test_title'])
            self.assertEqual(payload['scan_type'],'Semgrep JSON Report')


class PublicEngineMetadataTests(unittest.TestCase):
    def test_normalized_results_export_only_public_engine_identity(self):
        from test_normalize_results import NormalizeResultsTests
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);helper=NormalizeResultsTests();helper.fixture(p,True)
            m=json.loads((p/'run.json').read_text());m['sast_engine']=dict(name='opengrep',version='2.0.0',mode='intrafile',private_extra='PRIVATE_ENGINE_METADATA');(p/'run.json').write_text(json.dumps(m))
            result,data=helper.run_cli(p)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn('PRIVATE_ENGINE_METADATA',json.dumps(data))
            self.assertEqual(data['sast_engine'],dict(name='opengrep',version='2.0.0',mode='intrafile'))

    def test_finding_exception_identity_does_not_export_engine_extras(self):
        row=dict(check_id='sql',path='/src/App.java',start=dict(line=1))
        manifest=dict(rules_sha256='a'*64,finding_file_sha256={'App.java':'b'*64},sast_engine=dict(name='opengrep',version='2.0.0',mode='intrafile',private_extra='PRIVATE_ENGINE_METADATA'))
        self.assertNotIn('PRIVATE_ENGINE_METADATA',json.dumps(identify(row,manifest,'project','main')))


class ReportValidationCLITests(unittest.TestCase):
    def test_validator_reads_requested_reports_without_container_python(self):
        from test_normalize_results import NormalizeResultsTests
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder);NormalizeResultsTests().fixture(p,True)
            script=Path(__file__).resolve().parents[1]/'scripts/validate_reports.py'
            result=subprocess.run([sys.executable,str(script),'--reports',str(p)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


class MalformedOpenGrepReportTests(unittest.TestCase):
    def test_malformed_report_cannot_escape_as_unhandled_exception(self):
        for data in [[],{'version':'2.0.0','errors':{'message':'bad'}},{'version':'2.0.0','errors':[None]}]:
            with self.subTest(data=data),tempfile.TemporaryDirectory() as folder:
                p=Path(folder);(p/'semgrep.json').write_text(json.dumps(data))
                with patch('run_scan.compose',return_value=subprocess.CompletedProcess([],0)),patch('run_scan.subprocess.run'):
                    try:result=run_one('semgrep',{'SCAN_LANGUAGES':'["java"]'},p,'malformed',10)
                    except Exception as error:self.fail('Unhandled malformed scanner report: '+type(error).__name__)
                self.assertEqual(result['status'],'technical_error')


class KnownMissRuleBindingTests(unittest.TestCase):
    def test_known_miss_requires_matching_suite_rule_hash(self):
        import test_community_regressions as regression
        baseline={'known_misses':{'prepared/Unsafe.java':'a'*64},'suite_rule_sha256':{'prepared':'b'*64}}
        self.assertEqual(regression.suite_known_misses(baseline,'prepared','b'*64),{'Unsafe.java':'a'*64})
        with self.assertRaises(ValueError):regression.suite_known_misses(baseline,'prepared','c'*64)

    def test_unbound_known_miss_is_rejected(self):
        import test_community_regressions as regression
        with self.assertRaises(ValueError):regression.suite_known_misses({'known_misses':{'prepared/Unsafe.java':'a'*64}},'prepared','b'*64)


if __name__ == '__main__':
    unittest.main()
