"""Behavioral contracts for the shared result format; no scanner/application execution."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/normalize_results.py'


class NormalizeResultsTests(unittest.TestCase):
    def test_npm_evidence_does_not_claim_java_dependency_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            manifest = json.loads((root / 'run.json').read_text())
            manifest['snapshot']['language_files'] = {'java': 1, 'javascript': 1}
            manifest['sast_scope'] = {'configured': True, 'config_sha256': 'e' * 64,
                'files_in_scope': 1, 'excluded_files_total': 2, 'private_extra': 'DO_NOT_EXPORT_SCOPE_EXTRA'}
            (root / 'run.json').write_text(json.dumps(manifest))
            (root / 'trivy.json').write_text(json.dumps({'SchemaVersion': 2,
                'ArtifactType': 'filesystem', 'ArtifactName': '/src', 'Results': [
                    {'Target': 'ui/package-lock.json', 'Type': 'npm',
                     'Packages': [{'Name': 'demo', 'Version': '1.0'}]}]}))
            result, data = self.run_cli(root)
            self.assertEqual(result.returncode, 0)
            detail = data['scanners']['trivy'].get('dependency_coverage', {})
            self.assertEqual(detail.get('status'), 'partial')
            self.assertEqual(detail['ecosystems']['java']['status'], 'not_checked')
            self.assertEqual(detail['ecosystems']['javascript']['status'], 'package_evidence_reported')
            self.assertEqual(detail['completeness'], 'not_established')
            self.assertEqual(data['scanners']['semgrep'].get('scope', {}).get('excluded_files_total'), 2)
            self.assertNotIn('DO_NOT_EXPORT_SCOPE_EXTRA', json.dumps(data))
            manifest['scanners']['semgrep']['status'] = 'technical_error'
            (root / 'run.json').write_text(json.dumps(manifest))
            result, data = self.run_cli(root, 'partial-scope.json')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(data['scanners']['semgrep']['status'], 'error')
            self.assertEqual(data['scanners']['semgrep'].get('scope', {}).get('excluded_files_total'), 2)

    def test_bytecode_findings_and_unchecked_status_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root, True)
            manifest = json.loads((root / 'run.json').read_text())
            bytecode = dict(schema_version=1, classes_analyzed=1, findings=[dict(
                rule_id='SQL_INJECTION_JDBC', priority=1, path='com/example/App.java', line=12,
                **{'class': 'com.example.App'}, method='query')])
            raw = json.dumps(bytecode).encode()
            (root / 'findsecbugs.json').write_bytes(raw)
            manifest['scanners']['findsecbugs'] = dict(status='complete', findings=1,
                artifacts={'class_count': 1}, report_sha256=hashlib.sha256(raw).hexdigest())
            (root / 'run.json').write_text(json.dumps(manifest))
            result, data = self.run_cli(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = [row for row in data['findings'] if row['scanner'] == 'findsecbugs']
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['severity'], 'HIGH')
            self.assertEqual(rows[0]['location'], {'path': 'com/example/App.java', 'line': 12})
            manifest['scanners']['findsecbugs'] = {'status': 'not_configured'}
            (root / 'run.json').write_text(json.dumps(manifest))
            result, data = self.run_cli(root, 'skipped.json')
            self.assertEqual(result.returncode, 0)
            self.assertEqual(data['scanners']['findsecbugs']['status'], 'not_checked')
            self.assertIsNone(data['scanners']['findsecbugs']['findings_count'])

    def fixture(self, root, fast=False):
        manifest = dict(run_id='run-fixture', status='complete', profile='fast' if fast else 'full',
            started_at='2026-11-13T00:00:00+00:00', languages=['java'],
            git={'commit': 'a'*40, 'dirty': False}, snapshot={'sha256': 'b'*64}, rules_sha256='c'*64,
            rule_catalog_version='3.1.0', images={'semgrep': 'semgrep/semgrep:1.184.0@sha256:'+'d'*64},
            scanners={name: {'status': 'skipped_profile' if fast and name=='trivy' else 'complete'}
                for name in ('semgrep','trivy','gitleaks')})
        (root/'run.json').write_text(json.dumps(manifest))
        (root/'semgrep.json').write_text(json.dumps(dict(results=[dict(check_id='rules.java-insecure-md5',
            path='/src/App.java', start={'line': 3}, extra={'severity':'WARNING', 'message':'PRIVATE_SENTINEL',
                'lines':'PRIVATE_SENTINEL', 'metadata': {'unexpected':'PRIVATE_SENTINEL'}})],
            errors=[], paths={'scanned':['/src/App.java']})))
        (root/'gitleaks.json').write_text(json.dumps([dict(RuleID='github-pat',File='/src/app.properties',
            StartLine=4,Secret='REDACTED',Match='PRIVATE_SENTINEL=REDACTED',Description='PRIVATE_SENTINEL',
            Commit='PRIVATE_SENTINEL', Message='PRIVATE_SENTINEL')]))
        if not fast:
            (root/'trivy.json').write_text(json.dumps(dict(SchemaVersion=2, ArtifactType='filesystem',
                ArtifactName='/src', Results=[dict(Target='pom.xml',Vulnerabilities=[dict(
                    VulnerabilityID='CVE-2021-44228',PkgName='org.apache.logging.log4j:log4j-core',
                    InstalledVersion='2.14.1', FixedVersion='2.15.0', Severity='CRITICAL',
                    Description='PRIVATE_SENTINEL', Title='PRIVATE_SENTINEL')])])) )

    def run_cli(self, root, name='normalized.json'):
        result = subprocess.run([sys.executable, str(SCRIPT), '--reports', str(root), '--project',
            'java-pilot', '--output', str(root/name)], capture_output=True, text=True)
        output = root/name
        return result, json.loads(output.read_text()) if output.exists() and not output.is_symlink() else None

    def test_shared_format_has_source_identity_locations_packages_and_hashed_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            raw={p.name:p.read_bytes() for p in root.iterdir()}
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(data['project_id'],'java-pilot')
            self.assertEqual(data['source_commit'],'a'*40)
            self.assertEqual(data['scan_id'],'run-fixture')
            self.assertEqual(data['status'],'complete')
            self.assertEqual(len(data['findings']),3)
            rows={f['scanner']:f for f in data['findings']}
            self.assertEqual(rows['semgrep']['location'],{'path':'App.java','line':3})
            self.assertEqual(rows['semgrep']['severity'],'MEDIUM')
            self.assertEqual(rows['gitleaks']['severity'],'UNKNOWN')
            self.assertEqual(rows['trivy']['package'],{'name':'org.apache.logging.log4j:log4j-core',
                'installed_version':'2.14.1','fixed_version':'2.15.0'})
            self.assertEqual(rows['trivy']['severity'],'CRITICAL')
            self.assertEqual(rows['semgrep']['evidence']['sha256'],hashlib.sha256(raw['semgrep.json']).hexdigest())
            self.assertEqual(rows['semgrep']['evidence']['pointer'],'/results/0')
            self.assertFalse(data['legal_compliance_established'])
            self.assertTrue(all(f['review_status']=='needs_review' for f in data['findings']))
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(data))
            self.assertNotIn('REDACTED',json.dumps(data))
            self.assertEqual(raw,{name:(root/name).read_bytes() for name in raw})
            self.assertEqual((root/'normalized.json').stat().st_mode & 0o777,0o600)

    def test_fast_is_complete_with_explicitly_unchecked_sca(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root,True)
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(data['scanners']['trivy']['status'],'not_checked')
            self.assertIsNone(data['scanners']['trivy']['findings_count'])
            self.assertEqual({f['scanner'] for f in data['findings']},{'semgrep','gitleaks'})

    def test_missing_report_does_not_hide_healthy_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root); (root/'semgrep.json').unlink()
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertEqual(data['status'],'incomplete')
            self.assertEqual(data['scanners']['semgrep']['status'],'error')
            self.assertIsNone(data['scanners']['semgrep']['findings_count'])
            self.assertEqual({f['scanner'] for f in data['findings']},{'trivy','gitleaks'})

    def test_failed_manifest_and_timeout_cannot_become_success_from_stale_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            m=json.loads((root/'run.json').read_text()); m['status']='failed'
            m['scanners']['semgrep']['status']='timeout'; (root/'run.json').write_text(json.dumps(m))
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertEqual(data['scanners']['semgrep']['status'],'error')
            self.assertNotIn('semgrep',{f['scanner'] for f in data['findings']})

    def test_fingerprints_are_repeatable_but_not_defectdojo_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            first,data=self.run_cli(root)
            second,again=self.run_cli(root,'second.json')
            self.assertEqual(first.returncode,0,first.stderr); self.assertEqual(second.returncode,0,second.stderr)
            self.assertEqual([f['fingerprint'] for f in data['findings']],
                [f['fingerprint'] for f in again['findings']])
            self.assertEqual(len({f['fingerprint'] for f in data['findings']}),3)
            m=json.loads((root/'run.json').read_text()); m['git']['commit']=None
            (root/'run.json').write_text(json.dumps(m))
            third,no_git=self.run_cli(root,'no-git.json')
            self.assertEqual(third.returncode,0,third.stderr)
            self.assertIsNone(no_git['source_commit'])
            self.assertIn('source_commit_unavailable',no_git['evidence_gaps'])

    def test_supports_raw_subdirectory_and_rejects_symlink_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            (root/'raw').mkdir()
            for name in ('semgrep','trivy','gitleaks'):
                (root/(name+'.json')).rename(root/'raw'/(name+'.json'))
            (root/'semgrep.json').symlink_to(root/'raw/semgrep.json')
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertEqual(data['scanners']['semgrep']['status'],'error')
            self.assertEqual(data['scanners']['trivy']['report']['path'],'raw/trivy.json')

    def test_refuses_overwrite_and_outside_source_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            (root/'normalized.json').write_text('DO_NOT_OVERWRITE')
            result,_=self.run_cli(root,'second.json')
            self.assertEqual(result.returncode,0,result.stderr)
            result=subprocess.run([sys.executable,str(SCRIPT),'--reports',str(root),'--project','java-pilot',
                '--output',str(root/'normalized.json')],capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertEqual((root/'normalized.json').read_text(),'DO_NOT_OVERWRITE')
            data=json.loads((root/'semgrep.json').read_text()); data['results'][0]['path']='../../outside.java'
            (root/'semgrep.json').write_text(json.dumps(data))
            result,bad=self.run_cli(root,'invalid-path.json')
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertEqual(bad['scanners']['semgrep']['status'],'error')

    def test_dependency_without_a_known_fix_is_still_a_valid_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            data=json.loads((root/'trivy.json').read_text())
            data['Results'][0]['Vulnerabilities'][0]['FixedVersion']=''
            (root/'trivy.json').write_text(json.dumps(data))
            result,normalized=self.run_cli(root)
            self.assertEqual(result.returncode,0,result.stderr)
            row=next(f for f in normalized['findings'] if f['scanner']=='trivy')
            self.assertIsNone(row['package']['fixed_version'])

    def test_clean_results_are_execution_success_without_a_compliance_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            data=json.loads((root/'semgrep.json').read_text()); data['results']=[]
            (root/'semgrep.json').write_text(json.dumps(data))
            data=json.loads((root/'trivy.json').read_text()); data['Results']=[]
            (root/'trivy.json').write_text(json.dumps(data)); (root/'gitleaks.json').write_text('[]')
            result,normalized=self.run_cli(root)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(normalized['findings'],[])
            self.assertFalse(normalized['legal_compliance_established'])
            self.assertEqual(normalized['quality_status'],'not_checked')
            self.assertTrue(all(s['coverage']=='not_established' for s in normalized['scanners'].values()))

    def test_invalid_scanner_state_preserves_other_scanners(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root,True)
            m=json.loads((root/'run.json').read_text()); m['scanners']['trivy']=[]
            (root/'run.json').write_text(json.dumps(m))
            result,data=self.run_cli(root)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertIsNotNone(data,'Invalid per-scanner metadata must not discard healthy evidence')
            self.assertEqual(data['scanners']['trivy']['status'],'error')
            self.assertEqual({f['scanner'] for f in data['findings']},{'semgrep','gitleaks'})

    def test_unredacted_secret_is_rejected_without_exposing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            data=json.loads((root/'gitleaks.json').read_text()); data[0]['Secret']='PRIVATE_SENTINEL'
            (root/'gitleaks.json').write_text(json.dumps(data))
            result,normalized=self.run_cli(root)
            self.assertEqual(result.returncode,2,result.stderr)
            self.assertEqual(normalized['scanners']['gitleaks']['status'],'error')
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(normalized)+result.stdout+result.stderr)
