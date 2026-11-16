import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('java_comparison', Path(__file__).with_name('live_java_analyzer_comparison.py'))
comparison = importlib.util.module_from_spec(spec)
spec.loader.exec_module(comparison)


class AnalyzerMeasurementTests(unittest.TestCase):
    def test_distinguishes_all_four_outcomes_without_counting_duplicates(self):
        expected = {'bad_found': True, 'bad_missed': True, 'safe_flagged': False, 'safe_clear': False}
        self.assertEqual(comparison.measure(expected, {'bad_found', 'safe_flagged'}),
            {'tp': ['bad_found'], 'fn': ['bad_missed'], 'fp': ['safe_flagged'], 'tn': ['safe_clear']})

    def test_unknown_methods_are_not_silently_scored(self):
        with self.assertRaises(ValueError):
            comparison.measure({'bad': True}, {'unknown'})

    def test_invalid_ground_truth_cannot_drop_cases_from_the_denominator(self):
        for expected in ({'safe': 'false'}, {}, {'bad': 1}):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                comparison.measure(expected, set())
