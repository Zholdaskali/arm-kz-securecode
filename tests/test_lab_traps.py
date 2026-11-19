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

class LabTrapCLIReportingTests(unittest.TestCase):
    def run_case(self, rule_ids, flags, false_positive=False, corrupt=False):
        import subprocess,sys
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)
            raw={'results':[{'check_id':'anything','path':'/src/securecode_lab_cases/negative.py'}] if false_positive else []}
            (p/'semgrep.json').write_text('invalid' if corrupt else json.dumps(raw))
            (p/'gitleaks.json').write_text(json.dumps([{'RuleID':'github-pat','File':'/src/securecode_lab_cases/application.properties'}]))
            (p/'expected.json').write_text(json.dumps({'semgrep_checks':[{'name':'tempfile gap','rule_ids':rule_ids}]}))
            script=Path(__file__).resolve().parents[1]/'lab/local-gitlab/check_traps.py'
            result=subprocess.run([sys.executable,str(script),'--reports',str(p),'--expected',str(p/'expected.json'),'--output',str(p/'traps.md'),'--profile','fast',*flags],capture_output=True,text=True)
            return result,(p/'traps.md').read_text() if (p/'traps.md').exists() else ''

    def test_explicit_known_gap_is_visible_and_only_opt_in_is_nonblocking(self):
        strict,text=self.run_case([],[])
        self.assertEqual(strict.returncode,1)
        result,text=self.run_case([],['--allow-known-gaps'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('MISSED',text)
        self.assertIn('Известный пробел',text)

    def test_opt_in_cannot_waive_unexpected_miss_false_positive_or_technical_error(self):
        for rules,fp,corrupt,expected in [(['expected-rule'],False,False,1),([],True,False,1),([],False,True,2)]:
            with self.subTest(rules=rules,fp=fp,corrupt=corrupt):
                result,_=self.run_case(rules,['--allow-known-gaps'],fp,corrupt)
                self.assertEqual(result.returncode,expected,result.stderr)
