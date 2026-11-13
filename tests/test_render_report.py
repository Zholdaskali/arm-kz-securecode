import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from render_report import render


class ReportTests(unittest.TestCase):
    def test_findings_are_suggestions_and_secret_fields_not_copied(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            data = {
                'semgrep': {'results': [], 'errors': [], 'paths': {'scanned': ['/src/Example.java']}},
                'trivy': {'SchemaVersion': 2, 'ArtifactName': '/src', 'ArtifactType': 'filesystem',
                          'Results': [{'Target': 'pom.xml', 'Vulnerabilities': [
                              {'VulnerabilityID': 'CVE-TEST', 'PkgName': 'demo', 'Severity': 'HIGH'}]}]},
                'gitleaks': [{'RuleID': 'demo', 'File': '<script>bad</script>.java', 'StartLine': 3,
                              'Secret': 'REDACTED', 'Match': 'REDACTED',
                              'Description': 'DO_NOT_COPY', 'Line': 'DO_NOT_COPY'}]}
            for name, value in data.items():
                (p / f'{name}.json').write_text(json.dumps(value))
            output = p / 'review.md'
            self.assertEqual(render(p, output), 0)
            text = output.read_text()
            self.assertIn('Возможная уязвимость зависимости', text)
            self.assertIn('Возможный секрет', text)
            self.assertNotIn('DO_NOT_COPY', text)
            self.assertNotIn('<script>', text)
            self.assertIn('строка 3', text)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(render(p, output, technical_failure=True), 1)
            self.assertIn('Сканирование неполное', output.read_text())

    def test_missing_reports_are_not_clean_results(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.assertEqual(render(p, p / 'review.md'), 1)
            self.assertEqual((p / 'review.md').read_text().count('**Не проверено:**'), 3)

    def test_fast_summary_does_not_present_sca_as_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p / 'run.json').write_text(json.dumps({'status': 'complete', 'profile': 'fast',
                'scanners': {'semgrep': {'status': 'complete'}, 'gitleaks': {'status': 'complete'},
                             'trivy': {'status': 'skipped_profile'}}}))
            (p / 'semgrep.json').write_text(json.dumps({'results': [], 'errors': [],
                                                     'paths': {'scanned': ['/src/example.py']}}))
            (p / 'gitleaks.json').write_text('[]')
            self.assertEqual(render(p, p / 'review.md'), 0)
            text = (p / 'review.md').read_text()
            self.assertIn('| Зависимости — SCA | Не запускалась: fast | Не определено |', text)
            self.assertIn('невыполненные проверки остаются непроверенными', text)
            self.assertIn('controls-kz.md', text)

    def test_valid_json_cannot_override_failed_scanner_status(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            (p / 'run.json').write_text(json.dumps({'status': 'complete', 'profile': 'fast',
                'scanners': {'semgrep': {'status': 'technical_error'},
                             'gitleaks': {'status': 'complete'}, 'trivy': {'status': 'skipped_profile'}}}))
            (p / 'semgrep.json').write_text(json.dumps({'results': [], 'errors': [],
                                                     'paths': {'scanned': ['/src/example.py']}}))
            (p / 'gitleaks.json').write_text('[]')
            self.assertEqual(render(p, p / 'review.md'), 1)
            text = (p / 'review.md').read_text()
            self.assertIn('| Код — SAST | Ошибка / не проверено | Не определено |', text)
            self.assertNotIn('В выполненных проверках сигналы не обнаружены', text)


if __name__ == '__main__':
    unittest.main()
