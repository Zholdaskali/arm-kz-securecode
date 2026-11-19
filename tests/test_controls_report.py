import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from community_rules import load_catalog
from controls_report import ROOT, evaluate, validate_matrix, write_report


class ControlMatrixTests(unittest.TestCase):
    def fixture(self, folder, fast=False, finding=False, secret=False):
        (folder / 'run.json').write_text(json.dumps({
            'run_id': 'fixture-run', 'status': 'complete', 'profile': 'fast' if fast else 'full',
            'snapshot': {'sha256': 'a' * 64}, 'rules_sha256': 'b' * 64, 'languages': ['java'],
            'git': {'commit': 'c' * 40}, 'scanners': {
                name: {'status': 'skipped_profile' if fast and name == 'trivy' else 'complete'}
                for name in ('semgrep', 'trivy', 'gitleaks')}}))
        results = [{'check_id': 'rules.java-insecure-md5', 'path': '/src/App.java', 'start': {'line': 3}}] if finding else []
        (folder / 'semgrep.json').write_text(json.dumps({'results': results, 'errors': [], 'paths': {'scanned': ['/src/App.java']}}))
        if not fast:
            (folder / 'trivy.json').write_text(json.dumps({'SchemaVersion': 2, 'ArtifactName': '/src', 'ArtifactType': 'filesystem'}))
        (folder / 'gitleaks.json').write_text(json.dumps([{'RuleID': 'test', 'File': '/src/config', 'StartLine': 1,
                                                        'Secret': 'REDACTED', 'Match': 'REDACTED',
                                                        'Description': 'NEVER_COPY_TEST_CANARY'}] if secret else []))

    def test_clean_scan_never_becomes_legal_compliance(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p)
            self.assertEqual(write_report(p), 0)
            data = json.loads((p / 'controls-kz.json').read_text())
            self.assertFalse(data['legal_compliance_established'])
            self.assertTrue(all(x['normative_status'] == 'requires_expert' for x in data['controls']))
            self.assertTrue(all(x['clause'] is None for x in data['controls']))
            self.assertEqual((p / 'controls-kz.md').stat().st_mode & 0o777, 0o600)

    def test_fast_sca_is_not_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, fast=True)
            self.assertEqual(write_report(p), 0)
            controls = json.loads((p / 'controls-kz.json').read_text())['controls']
            sca = next(x for x in controls if x['control_id'] == 'SC-KZ-SCA')
            self.assertEqual(sca['technical_status'], 'not_checked')
            self.assertIsNone(sca['findings_count'])

    def test_retired_rules_do_not_claim_community_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder); self.fixture(p)
            manifest = json.loads((p / 'run.json').read_text())
            manifest['java_security_profile'] = 'priority'
            (p / 'run.json').write_text(json.dumps(manifest))
            _, data = evaluate(p, ROOT / 'controls/controls_kz.json')
            controls = [c for c in data['controls'] if c['scanner'] == 'semgrep']
            self.assertTrue(controls)
            self.assertTrue(all(c['technical_status'] == 'not_checked' for c in controls))

    def test_evidence_pointer_and_hash_are_bound_to_raw_report(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, finding=True)
            _, data = evaluate(p, ROOT / 'controls/controls_kz.json')
            crypto = next(x for x in data['controls'] if x['control_id'] == 'SC-KZ-CRYPTO')
            self.assertIsNone(crypto['findings_count'])
            self.assertEqual(crypto['technical_status'], 'not_checked')
            self.assertEqual(crypto['evidence']['reason'], 'control_rules_not_enabled')
            self.assertEqual(crypto['evidence']['pointers'], [])
            self.assertEqual(crypto['evidence']['sha256'], hashlib.sha256((p / 'semgrep.json').read_bytes()).hexdigest())
            self.assertEqual(crypto['normative_status'], 'requires_expert')

    def test_secret_contents_and_descriptions_are_not_exported(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p, secret=True)
            self.assertEqual(write_report(p), 0)
            self.assertNotIn('NEVER_COPY_TEST_CANARY', (p / 'controls-kz.json').read_text())
            self.assertNotIn('NEVER_COPY_TEST_CANARY', (p / 'controls-kz.md').read_text())

    def test_missing_evidence_returns_not_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.assertEqual(write_report(p), 2)
            self.assertIn('НЕ ПРОВЕРЕНО', (p / 'controls-kz.md').read_text())
            self.assertFalse(json.loads((p / 'controls-kz.json').read_text())['legal_compliance_established'])

    def test_invalid_scanner_report_is_not_silently_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p)
            (p / 'trivy.json').write_text('{broken')
            self.assertEqual(write_report(p), 2)

    def test_unknown_rules_documents_and_duplicate_ids_are_rejected(self):
        matrix = json.loads((ROOT / 'controls/controls_kz.json').read_text())
        catalog = load_catalog()
        for field, value in [('rule_ids', ['nonexistent-rule']), ('document_refs', ['unknown-document'])]:
            invalid = copy.deepcopy(matrix)
            invalid['controls'][0][field] = value
            with self.assertRaises(ValueError):
                validate_matrix(invalid, catalog)
        invalid = copy.deepcopy(matrix)
        invalid['controls'].append(invalid['controls'][0])
        with self.assertRaises(ValueError):
            validate_matrix(invalid, catalog)

    def test_malformed_matrix_never_leaves_a_successful_report(self):
        original = json.loads((ROOT / 'controls/controls_kz.json').read_text())
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.fixture(p)
            matrix = p / 'matrix.json'
            for field, value in [('documents', [42]), ('controls', [42]), ('schema_version', True)]:
                invalid = copy.deepcopy(original)
                invalid[field] = value
                matrix.write_text(json.dumps(invalid))
                self.assertEqual(write_report(p, matrix), 2)
                self.assertIn('НЕ ПРОВЕРЕНО', (p / 'controls-kz.md').read_text())

    def test_approval_flag_cannot_enable_automatic_legal_verdict(self):
        matrix = json.loads((ROOT / 'controls/controls_kz.json').read_text())
        matrix['controls'][0]['review_status'] = 'approved'
        with self.assertRaises(ValueError):
            validate_matrix(matrix, load_catalog())


if __name__ == '__main__':
    unittest.main()


class ActiveCommunityControlTests(unittest.TestCase):
    fixture = ControlMatrixTests.fixture
    def test_full_community_id_keeps_evidence_pointer(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder); self.fixture(p, finding=True)
            report = json.loads((p / 'semgrep.json').read_text())
            report['results'][0]['check_id'] = 'rules.community.java.lang.security.audit.crypto.use-of-md5'
            (p / 'semgrep.json').write_text(json.dumps(report))
            matrix = json.loads((ROOT / 'controls/controls_kz.json').read_text())
            control = next(c for c in matrix['controls'] if c['control_id'] == 'SC-KZ-CRYPTO')
            control['rule_ids'] = ['java.lang.security.audit.crypto.use-of-md5']
            matrix['controls'] = [control]
            (p / 'matrix.json').write_text(json.dumps(matrix))
            catalog = {'rules': {'java.lang.security.audit.crypto.use-of-md5': {'language': 'java'}}}
            with patch('controls_report.load_catalog', return_value=catalog):
                _, result = evaluate(p, p / 'matrix.json')
            self.assertEqual(result['controls'][0]['technical_status'], 'findings_to_review')
            self.assertEqual(result['controls'][0]['evidence']['pointers'], ['/results/0'])
