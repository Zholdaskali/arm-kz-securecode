import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/dojo_import.py'


class DojoImportTests(unittest.TestCase):
    def fixture(self, p, fast=False):
        (p / 'projects.json').write_text(json.dumps({'projects':[dict(id='java-pilot', name='Test Java', repository='https://example.com/team/java', default_branch='main', languages=['java'], responsible_team='Test', source_path='.')]}))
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
            'java-pilot', '--projects', str(p / 'projects.json'), '--branch', 'main', '--plan'], capture_output=True, text=True)

    def test_native_payloads_do_not_copy_secrets_or_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            r = self.plan(p)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn('DO_NOT_COPY', r.stdout)
            d = json.loads(r.stdout)
            self.assertEqual(len(d['payloads']), 3)
            self.assertIn('Проверьте', d['payloads'][0]['data']['results'][0]['extra'].get('fix', ''))
            self.assertTrue(all(x['test_title'].endswith(' / run fixture') for x in d['payloads']))
            self.assertTrue(all(len(x['test_title']) <= 255 for x in d['payloads']))
            self.assertTrue(all(x['close_old_findings'] for x in d['payloads']))

    def test_each_run_import_uses_separate_tests_without_cross_run_deduplication(self):
        sys.path.insert(0, str(SCRIPT.parent))
        from dojo_import import sync, project_config

        class Client:
            def __init__(self):
                self.imports = []

            def list(self, resource, **kwargs):
                return [{'id': 1}] if resource == 'product_types' else []

            def request(self, path, method, fields, upload=None):
                if path == 'products/':
                    return {'id': 7}
                if path.startswith('tests/'):
                    return {}
                self.imports.append(fields)
                return {'test': len(self.imports), 'statistics': {}}

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            project = project_config(p / 'projects.json', 'java-pilot')
            client = Client()

            receipt = sync(client, p, project, 'main')

            self.assertEqual(receipt['status'], 'complete')
            self.assertEqual(len(client.imports), 3)
            titles = [item['test_title'] for item in client.imports]
            self.assertEqual(len(titles), len(set(titles)))
            self.assertTrue(all(title.endswith(' / run fixture') for title in titles))
            self.assertTrue(all(item['deduplication_on_engagement'] is True for item in client.imports))
            self.assertTrue(all(item['engagement_name'].endswith(' / run fixture') for item in client.imports))

    def test_fast_skip_is_not_an_empty_sca_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p, True)
            r = self.plan(p)
            self.assertEqual(r.returncode, 0, r.stderr)
            d = json.loads(r.stdout)
            self.assertEqual({x['scanner'] for x in d['payloads']}, {'semgrep', 'gitleaks'})
            self.assertEqual(d['checks']['trivy'], 'not_checked')

    def test_run_id_is_required_for_separate_run_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            self.fixture(p)
            manifest = json.loads((p / 'run.json').read_text())
            manifest['run_id'] = 'run with spaces'
            (p / 'run.json').write_text(json.dumps(manifest))

            result = self.plan(p)

            self.assertEqual(result.returncode, 2)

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
            project = project_config(p / 'projects.json', 'java-pilot')
            result = sync(Unavailable(), p, project, 'main')
            self.assertEqual(result['status'], 'incomplete')
            receipt = json.loads((p / 'dojo-import.json').read_text())
            self.assertIsNone(receipt['product_id'])
            self.assertEqual(receipt['registration_error'], 'API returned HTTP 503')
            self.assertEqual((p / 'dojo-import.json').stat().st_mode & 0o777, 0o600)
