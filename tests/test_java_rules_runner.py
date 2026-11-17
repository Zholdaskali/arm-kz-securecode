import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from test_java_rules import ROOT, compare, expectations, run_locked


class JavaRuleTests(unittest.TestCase):
    def test_every_rule_has_both_kinds_of_examples(self):
        catalog = json.loads((ROOT / 'rules/catalog.json').read_text())
        for profile, folder in (('standard', 'java-rules'), ('priority', 'java-priority')):
            ids = {id for id, item in catalog['rules'].items() if item['language'] == 'java'
                   and item.get('profile', 'standard') == profile}
            positive, negative = expectations(ROOT / 'tests' / folder, ids)
            self.assertEqual({item[0] for item in positive}, ids)
            self.assertEqual({item[0] for item in negative}, ids)

    def test_misses_false_positives_and_unannotated_results_are_distinct(self):
        positive = {('java-example', 'Example.java', 10)}
        negative = {('java-example', 'Example.java', 20)}
        data = {'results': [], 'errors': [], 'paths': {'scanned': ['/src/Example.java']}}
        self.assertEqual(compare(data, positive, negative), (positive, set(), set()))
        data['results'] = [dict(check_id='rules.java-example', path='/src/Example.java', start={'line': line})
                           for line in (20, 30)]
        self.assertEqual(compare(data, positive, negative),
                         (positive, negative, {('java-example', 'Example.java', 30)}))

    def test_scanner_failure_is_reported_as_technical_error(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch('test_java_rules.subprocess.run', return_value=subprocess.CompletedProcess([], 2)):
                self.assertEqual(run_locked(Path(folder)), 2)
            self.assertIn('ТЕХНИЧЕСКИЙ СБОЙ', (Path(folder) / 'coverage.md').read_text())


if __name__ == '__main__':
    unittest.main()
