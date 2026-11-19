import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from run_scan import source_from_config, snapshot, run_one
from validate_reports import validate


class ScanSecurityTests(unittest.TestCase):
    def test_invalid_package_inventory_cannot_be_a_successful_trivy_report(self):
        for packages in (False, {'Name': 'demo'}, ['demo']):
            data = {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src',
                    'Results': [{'Target': 'pom.xml', 'Type': 'pom', 'Packages': packages}]}
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                validate('trivy', data)

    def test_snapshot_rejects_input_larger_than_byte_budget(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            source = p / 'source'
            source.mkdir()
            (source / 'app.py').write_bytes(b'x' * 5)
            with patch.dict(os.environ, SNAPSHOT_MAX_BYTES='4'):
                with self.assertRaisesRegex(ValueError, 'SNAPSHOT_MAX_BYTES'):
                    snapshot(source, p / 'snapshot', p / 'reports')
            self.assertFalse((p / 'snapshot').exists())

    def test_snapshot_limits_directory_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            source = p / 'source'
            source.mkdir()
            (source / 'a.py').write_text('a = 1')
            (source / 'b.py').write_text('b = 2')
            with patch.dict(os.environ, SNAPSHOT_MAX_ENTRIES='1'):
                with self.assertRaisesRegex(ValueError, 'SNAPSHOT_MAX_ENTRIES'):
                    snapshot(source, p / 'snapshot', p / 'reports')
            self.assertFalse((p / 'snapshot').exists())

    def test_snapshot_deadline_stops_before_scanning(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            source = p / 'source'
            source.mkdir()
            (source / 'app.py').write_text('a = 1')
            with patch.dict(os.environ, SNAPSHOT_TIMEOUT_SECONDS='1'):
                with patch('time.monotonic', side_effect=[0, 2]):
                    with self.assertRaisesRegex(ValueError, 'SNAPSHOT_TIMEOUT_SECONDS'):
                        snapshot(source, p / 'snapshot', p / 'reports')
            self.assertFalse((p / 'snapshot').exists())

    def test_snapshot_rejects_invalid_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            source = p / 'source'
            source.mkdir()
            (source / 'app.py').write_text('a = 1')
            for name, value in [('SNAPSHOT_MAX_BYTES', '0'), ('SNAPSHOT_MAX_ENTRIES', '-1'),
                                ('SNAPSHOT_TIMEOUT_SECONDS', 'nan')]:
                with self.subTest(name=name), patch.dict(os.environ, {name: value}):
                    with self.assertRaisesRegex(ValueError, name):
                        snapshot(source, p / name, p / 'reports')

    def test_missing_and_empty_source_are_rejected_without_creation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'missing'
            config = {'services': {'semgrep': {'volumes': [{'source': str(path), 'target': '/src'}]}}}
            with self.assertRaises(FileNotFoundError):
                source_from_config(config)
            self.assertFalse(path.exists())
            path.mkdir()
            with self.assertRaises(ValueError):
                source_from_config(config)

    def test_snapshot_does_not_follow_external_symlink_or_copy_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'project'
            source.mkdir()
            (source / 'App.java').write_text('class App {}')
            reports = source / 'reports'
            reports.mkdir()
            (reports / 'private.txt').write_text('not for analysis')
            (source / 'outside').symlink_to(reports, target_is_directory=True)
            result = snapshot(source, root / 'snapshot', reports)
            self.assertEqual(result['java_files'], 1)
            self.assertFalse((root / 'snapshot/outside').exists())
            self.assertFalse((root / 'snapshot/reports').exists())

    def test_invalid_json_structures_and_zero_coverage_fail(self):
        data = {'results': [], 'errors': [], 'paths': {'scanned': []}}
        with self.assertRaises(ValueError):
            validate('semgrep', data)
        data['paths']['scanned'] = ['/src/App.java']
        data['results'] = [{'check_id': 'test', 'path': '/src/App.java', 'start': {}}]
        with self.assertRaises(ValueError):
            validate('semgrep', data)
        trivy = {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src',
                 'Results': [{'Target': 'pom.xml', 'Vulnerabilities': False}]}
        with self.assertRaises(ValueError):
            validate('trivy', trivy)

    def test_missing_language_coverage_sets_scanner_technical_error(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            data = {'results': [], 'errors': [], 'paths': {'scanned': ['/src/App.java']}}
            (p / 'semgrep.json').write_text(json.dumps(data))
            with patch('run_scan.compose', return_value=subprocess.CompletedProcess([], 0)):
                with patch('run_scan.subprocess.run'):
                    status = run_one('semgrep', {'SCAN_LANGUAGES': '["java", "python"]'}, p, 'coverage-test', 10)
            self.assertEqual(status['status'], 'technical_error')
            self.assertEqual(status['reason'], 'invalid_report_or_empty_coverage')

    def test_timeout_removes_named_container_and_records_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch('run_scan.compose', side_effect=subprocess.TimeoutExpired('docker', 1)):
                with patch('run_scan.subprocess.run') as cleanup:
                    result = run_one('trivy', {}, Path(folder), 'test-run', 1)
            self.assertEqual(result['reason'], 'timeout')
            self.assertEqual(cleanup.call_args.args[0], ['docker', 'rm', '-f', 'securecode-test-run-trivy'])
            status = json.loads((Path(folder) / 'trivy-status.json').read_text())
            self.assertEqual(status['status'], 'technical_error')


if __name__ == '__main__':
    unittest.main()
