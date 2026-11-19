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
    def test_smoke_fixtures_cover_positive_and_negative_samples(self):
        for language, rule, extensions in [('java', 'use-of-md5', ('.java',)),
                ('python', 'insecure-hash-algorithm-md5', ('.py',)),
                ('javascript', 'md5-used-as-password', ('.js',))]:
            pos, neg = expectations(ROOT / 'tests/community' / language, {rule}, extensions)
            self.assertEqual(len(pos), 1)
            self.assertEqual(len(neg), 1)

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
