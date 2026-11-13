import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/dojo_import.py'


class DojoImportTests(unittest.TestCase):
    def fixture(self, p, fast=False):
        (p / 'run.json').write_text(json.dumps({'run_id': 'fixture', 'status': 'complete',
            'profile': 'fast' if fast else 'full', 'languages': ['java'], 'rules_sha256': 'c' * 64,
            'git': {'commit': 'a' * 40}, 'snapshot': {'sha256': 'b' * 64},
            'started_at': '2026-11-13T00:00:00+00:00', 'scanners': {
                'semgrep': {'status': 'complete'}, 'gitleaks': {'status': 'complete'},
                'trivy': {'status': 'skipped_profile' if fast else 'complete'}}}))
        (p / 'semgrep.json').write_text(json.dumps({'results': [{'check_id': 'rules.java-insecure-md5',
            'path': '/src/App.java', 'start': {'line': 3}, 'extra': {'severity': 'WARNING',
            'message': 'DO_NOT_COPY', 'lines': 'DO_NOT_COPY', 'metadata': {'cwe': 'CWE-327'}}}],
            'errors': [], 'paths': {'scanned': ['/src/App.java']}}))
        (p / 'gitleaks.json').write_text(json.dumps([{'RuleID': 'test', 'File': '/src/config',
            'StartLine': 1, 'Secret': 'REDACTED', 'Match': 'x=REDACTED',
            'Description': 'DO_NOT_COPY', 'Message': 'DO_NOT_COPY'}]))
        if not fast:
            (p / 'trivy.json').write_text(json.dumps({'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src'}))

    def plan(self, p):
        return subprocess.run([sys.executable, str(SCRIPT), '--reports', str(p), '--project',
            'java-pilot', '--branch', 'main', '--plan'], capture_output=True, text=True)

    def test_native_payloads_do_not_copy_secrets_or_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            r = self.plan(p)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn('DO_NOT_COPY', r.stdout)
            d = json.loads(r.stdout)
            self.assertEqual(len(d['payloads']), 3)
            self.assertIn('Проверьте назначение хеша.', d['payloads'][0]['data']['results'][0]['extra'].get('fix', ''))
            self.assertTrue(all(x['close_old_findings'] for x in d['payloads']))

    def test_fast_skip_is_not_an_empty_sca_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p, True)
            r = self.plan(p)
            self.assertEqual(r.returncode, 0, r.stderr)
            d = json.loads(r.stdout)
            self.assertEqual({x['scanner'] for x in d['payloads']}, {'semgrep', 'gitleaks'})
            self.assertEqual(d['checks']['trivy'], 'not_checked')

    def test_missing_evidence_disables_closure_and_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            (p / 'semgrep.json').unlink()
            r = self.plan(p)
            self.assertEqual(r.returncode, 2)
            self.assertTrue(r.stdout, r.stderr)
            d = json.loads(r.stdout)
            self.assertEqual(d['checks']['semgrep'], 'technical_error')
            self.assertFalse(any(x['close_old_findings'] for x in d['payloads']))

    def test_registration_failure_leaves_private_error_receipt(self):
        sys.path.insert(0, str(SCRIPT.parent))
        from dojo_import import sync, project_config
        from dojo_client import DojoError
        class Unavailable:
            def list(self, *args, **kwargs):
                raise DojoError('API returned HTTP 503')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            project = project_config(SCRIPT.parents[1] / 'config/projects.json', 'java-pilot')
            result = sync(Unavailable(), p, project, 'main')
            self.assertEqual(result['status'], 'incomplete')
            receipt = json.loads((p / 'dojo-import.json').read_text())
            self.assertIsNone(receipt['product_id'])
            self.assertEqual(receipt['registration_error'], 'API returned HTTP 503')
            self.assertEqual((p / 'dojo-import.json').stat().st_mode & 0o777, 0o600)
