import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from ci_gate import evaluate


class CIGateTests(unittest.TestCase):
    def fixture(self, folder, severity='WARNING', cve=None, secret=False, complete=True):
        manifest = {'status': 'complete' if complete else 'failed',
                    'scanners': {n: {'status': 'complete'} for n in ('semgrep', 'trivy', 'gitleaks')}}
        data = {
            'run': manifest,
            'semgrep': {'errors': [], 'paths': {'scanned': ['/src/App.java']}, 'results': [
                {'check_id': 'test', 'path': '/src/App.java', 'start': {'line': 1},
                 'extra': {'severity': severity, 'message': 'NEVER_SHOW_RAW_MESSAGE'}}]},
            'trivy': {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src'},
            'gitleaks': []}
        if cve:
            data['trivy']['Results'] = [{'Target': 'pom.xml', 'Vulnerabilities': [
                {'VulnerabilityID': 'CVE-TEST', 'PkgName': 'demo', 'Severity': cve}]}]
        if secret:
            data['gitleaks'] = [{'RuleID': 'demo', 'File': '/src/config', 'StartLine': 1,
                                'Secret': 'REDACTED', 'Match': 'REDACTED'}]
        for name, value in data.items():
            (folder / (name + '.json')).write_text(json.dumps(value))

    def test_report_allows_findings_but_does_not_copy_contents(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, 'ERROR', 'CRITICAL', True)
            code, text = evaluate(p, 'report')
            self.assertEqual(code, 0)
            self.assertNotIn('NEVER_SHOW_RAW_MESSAGE', text)
            self.assertIn('Кандидатов по порогу high: 3', text)

    def test_high_thresholds_and_strict(self):
        for severity, cve, secret, blocked in [
            ('WARNING', 'MEDIUM', False, False), ('ERROR', None, False, True),
            ('INFO', 'HIGH', False, True), ('INFO', None, True, True)]:
            with self.subTest(severity=severity, cve=cve, secret=secret):
                with tempfile.TemporaryDirectory() as folder:
                    p = Path(folder)
                    self.fixture(p, severity, cve, secret)
                    self.assertEqual(evaluate(p, 'high')[0], int(blocked))
                    self.assertEqual(evaluate(p, 'strict')[0], 1)

    def test_incomplete_scan_rejected_in_every_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, complete=False)
            for mode in ('report', 'high', 'strict'):
                with self.assertRaises(ValueError):
                    evaluate(p, mode)

    def test_fast_requires_explicit_skip_and_never_claims_sca_passed(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p)
            manifest_path = p / 'run.json'
            manifest = json.loads(manifest_path.read_text())
            manifest['profile'] = 'fast'
            manifest['scanners']['trivy'] = {'status': 'skipped_profile'}
            manifest_path.write_text(json.dumps(manifest))
            (p / 'trivy.json').unlink()
            code, text = evaluate(p, 'report')
            self.assertEqual(code, 0)
            self.assertIn('зависимости не проверены', text)
            manifest['scanners']['trivy'] = {'status': 'technical_error'}
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                evaluate(p, 'report')

    def test_partial_language_coverage_cannot_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p)
            manifest = json.loads((p / 'run.json').read_text())
            manifest['languages'] = ['java', 'python']
            (p / 'run.json').write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                evaluate(p, 'report')

    def test_invalid_severity_or_zero_coverage_cannot_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, severity='UNRECOGNIZED')
            with self.assertRaises(ValueError):
                evaluate(p, 'high')
            self.fixture(p)
            target = p / 'semgrep.json'
            data = json.loads(target.read_text())
            data['paths']['scanned'] = []
            target.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                evaluate(p, 'report')


if __name__ == '__main__':
    unittest.main()
