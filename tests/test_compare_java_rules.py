from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import compare_java_rules as comparison


class JavaRuleComparisonTests(unittest.TestCase):
    def test_wrong_category_and_duplicate_signals_cannot_inflate_detection(self):
        expected = {'BenchmarkTest00001': ('sqli', True),
                    'BenchmarkTest00002': ('sqli', False),
                    'BenchmarkTest00003': ('xss', True)}
        def row(case, cwe):
            return {'path': '/src/' + case + '.java', 'check_id': 'test-rule', 'start': {'line': 1},
                    'extra': {'metadata': {'cwe': [cwe]}}}
        raw = {'errors': [], 'paths': {'scanned': ['/src/' + p + '.java' for p in expected]},
               'results': [row('BenchmarkTest00001', 'CWE-89'), row('BenchmarkTest00001', 'CWE-89'),
                           row('BenchmarkTest00002', 'CWE-89'), row('BenchmarkTest00003', 'CWE-89')]}
        result = comparison.measure(raw, expected)
        self.assertEqual(result['totals'], {'tp': 1, 'fn': 1, 'fp': 1, 'tn': 0})
        self.assertEqual(result['categories']['xss']['fn'], ['BenchmarkTest00003'])

    def test_parse_errors_and_missing_cases_prevent_a_quality_score(self):
        expected = {'BenchmarkTest00001': ('sqli', True)}
        for raw in ({'errors': [{}], 'paths': {'scanned': ['/src/BenchmarkTest00001.java']}, 'results': []},
                    {'errors': [], 'paths': {'scanned': ['/src/Other.java']}, 'results': []}):
            with self.assertRaises(ValueError):
                comparison.measure(raw, expected)

    def test_weak_hash_and_cipher_are_not_confused_by_shared_cwe327(self):
        self.assertEqual(comparison.categories({'check_id': 'java-insecure-md5',
            'extra': {'metadata': {'cwe': 'CWE-327'}}}), {'hash'})
        self.assertEqual(comparison.categories({'check_id': 'java-weak-cipher',
            'extra': {'metadata': {'cwe': 'CWE-327'}}}), {'crypto'})
