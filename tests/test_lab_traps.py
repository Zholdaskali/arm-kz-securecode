import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('lab_traps', Path(__file__).resolve().parents[1] / 'lab/local-gitlab/check_traps.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class LabTrapsTests(unittest.TestCase):
    def test_unrelated_finding_cannot_satisfy_trap(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'semgrep.json').write_text(json.dumps({'results': [
                {'check_id': 'rules.python.python-weak-hash', 'path': '/src/django/example.py'}]}))
            (p / 'gitleaks.json').write_text('[]')
            rows = lab.assess(p, {'semgrep_rules': ['python-weak-hash']}, 'fast')
            self.assertIn(('python-weak-hash', 'MISSED'), rows)
            self.assertIn(('synthetic github-pat', 'MISSED'), rows)
            self.assertIn(('CVE-2021-44228', 'NOT_CHECKED_FAST'), rows)

    def test_safe_example_is_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'semgrep.json').write_text(json.dumps({'results': [
                {'check_id': 'python-weak-hash', 'path': '/src/securecode_lab_cases/negative.py'}]}))
            (p / 'gitleaks.json').write_text('[]')
            self.assertIn(('safe examples', 'FALSE_POSITIVE'), lab.assess(p, {'semgrep_rules': []}, 'fast'))

    def test_missing_sca_evidence_is_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'semgrep.json').write_text('{"results": []}')
            (p / 'gitleaks.json').write_text('[]')
            with self.assertRaises(FileNotFoundError):
                lab.assess(p, {'semgrep_rules': []}, 'full')

    def test_explicit_uncovered_trap_is_not_silently_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'semgrep.json').write_text('{"results": []}')
            (p / 'gitleaks.json').write_text('[]')
            checks = {'semgrep_checks': [{'name': 'tempfile trap', 'rule_ids': []}]}
            self.assertIn(('tempfile trap', 'MISSED'), lab.assess(p, checks, 'fast'))
