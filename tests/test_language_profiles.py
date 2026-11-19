import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from language_profiles import PROFILES, coverage, language_of, select_languages, semgrep_arguments
from run_scan import snapshot
from test_java_rules import expectations, ROOT


class LanguageProfileTests(unittest.TestCase):
    def test_detect_mixed_and_typescript_alias(self):
        counts = {'java': 1, 'python': 2, 'javascript': 3}
        self.assertEqual(select_languages(counts, 'auto'), list(PROFILES))
        self.assertEqual(select_languages(counts, 'typescript'), ['javascript'])
        self.assertEqual(language_of('src/index.tsx'), 'javascript')
        self.assertIsNone(language_of('node_modules/library/index.js'))
        with self.assertRaises(ValueError):
            select_languages({'java': 0}, 'java')
        with self.assertRaises(ValueError):
            select_languages({}, '../outside')

    def test_snapshot_accepts_python_without_java(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'source'
            source.mkdir()
            (source / 'app.py').write_text('print("public fixture")')
            result = snapshot(source, root / 'snapshot', root / 'reports')
            self.assertEqual(result['java_files'], 0)
            self.assertEqual(result['language_files']['python'], 1)

    def test_missing_language_coverage_fails_even_when_java_was_scanned(self):
        data = {'paths': {'scanned': ['/src/App.java']}}
        with self.assertRaises(ValueError):
            coverage(data, ['java', 'python'])
        self.assertEqual(coverage(data, ['java']), {'java': 1})

    def test_only_allowlisted_local_configs(self):
        args = semgrep_arguments(['python', 'javascript'])
        self.assertIn('/rules/community/python', args)
        self.assertIn('/rules/community/javascript', args)
        with self.assertRaises(ValueError):
            semgrep_arguments(['https://example.invalid/rules'])

    def test_retired_priority_profile_fails_instead_of_changing_scope_silently(self):
        with self.assertRaises(ValueError):
            semgrep_arguments(['java'], java_profile='priority')


if __name__ == '__main__':
    unittest.main()
