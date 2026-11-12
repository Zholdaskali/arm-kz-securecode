"""Check that the test harness itself fails when scanners miss the traps."""
import contextlib
import io
import json
import subprocess
import tempfile
import threading
import os
from unittest.mock import patch
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from self_test import assess, run_locked


class TrapTests(unittest.TestCase):
    def test_empty_reports_fail_positive_tests(self):
        reports = {
            'semgrep': {'results': [], 'errors': [], 'paths': {'scanned': ['/src/Example.java']}},
            'trivy': {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src'},
            'gitleaks': [],
        }
        for name, data in reports.items():
            with self.subTest(scanner=name):
                self.assertFalse(assess(name, data, True)[0], 'Missed trap must fail')
                self.assertTrue(assess(name, data, False)[0])

    def test_missed_traps_are_reported_and_exit_nonzero(self):
        empty = {
            'semgrep': {'results': [], 'errors': [], 'paths': {'scanned': ['/src/Example.java']}},
            'trivy': {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src'},
            'gitleaks': [],
        }

        def fake_scanner(command, **kwargs):
            name = command[-1]
            target = Path(kwargs['env']['REPORTS_DIR']) / (name + '.json')
            target.write_text(json.dumps(empty[name]))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as folder:
            with patch('self_test.subprocess.run', side_effect=fake_scanner):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = run_locked(Path(folder))
            text = (Path(folder) / 'summary.md').read_text()
            self.assertEqual(code, 1)
            self.assertEqual(text.count('ПРОПУСК ЛОВУШКИ'), 3)
            self.assertIn('Есть пропуски или сбои', text)

    def test_parallel_workers_overlap_and_all_failures_are_collected(self):
        barrier = threading.Barrier(3)
        calls = []
        mutex = threading.Lock()

        def failing_scanner(command, **kwargs):
            with mutex:
                calls.append((kwargs['env']['SOURCE_DIR'], command[-1]))
            # Если запуск последовательный, барьер завершается ошибкой.
            barrier.wait(timeout=5)
            return subprocess.CompletedProcess(command, 2)

        with tempfile.TemporaryDirectory() as folder:
            with patch.dict(os.environ, {'SCAN_MODE': 'parallel'}):
                with patch('self_test.subprocess.run', side_effect=failing_scanner):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = run_locked(Path(folder))
            text = (Path(folder) / 'summary.md').read_text()
            self.assertEqual(code, 1)
            self.assertEqual(len(calls), 6)
            self.assertEqual(text.count('ТЕХНИЧЕСКИЙ СБОЙ'), 6)

    def test_wrong_cve_does_not_satisfy_trivy_test(self):
        report = {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src',
                  'Results': [{'Target': 'pom.xml', 'Vulnerabilities': [
                      {'VulnerabilityID': 'CVE-OTHER', 'PkgName': 'org.apache.logging.log4j:log4j-core',
                       'InstalledVersion': '2.14.1', 'Severity': 'HIGH'}]}]}
        self.assertFalse(assess('trivy', report, True)[0])
        report['Results'][0]['Vulnerabilities'][0]['VulnerabilityID'] = 'CVE-2021-44228'
        self.assertTrue(assess('trivy', report, True)[0])
        self.assertFalse(assess('trivy', report, False)[0])

    def test_unredacted_secret_is_technical_failure(self):
        with self.assertRaises(ValueError):
            assess('gitleaks', [{'RuleID': 'github-pat', 'File': '/src/config/application.properties',
                                'StartLine': 3, 'Secret': 'not-redacted', 'Match': 'not-redacted'}], True)


if __name__ == '__main__':
    unittest.main()
