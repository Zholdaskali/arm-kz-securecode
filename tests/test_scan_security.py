import json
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
