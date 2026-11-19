import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from sast_scope import prepare_scope


class SASTScopeTests(unittest.TestCase):
    def prepare(self, root, config):
        file = root / 'scope.json'
        file.write_text(json.dumps(config))
        return prepare_scope(root / 'source', root / 'selected', file)

    def source(self, root):
        for path, text in [('app/App.java', 'class App {}'), ('vendor/lib.js', 'vendor'),
                           ('vendor2/own.js', 'first party')]:
            file = root / 'source' / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)

    def test_prefix_boundaries_keep_sibling_code_and_original_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.source(p)
            info = self.prepare(p, {'schema_version': 1, 'include_paths': ['.'],
                'exclude_paths': [{'path': 'vendor', 'reason': 'Prebuilt library'}]})
            self.assertFalse((p / 'selected/vendor/lib.js').exists())
            self.assertEqual((p / 'selected/vendor2/own.js').read_text(), 'first party')
            self.assertEqual((p / 'source/vendor/lib.js').read_text(), 'vendor')
            self.assertEqual(info['language_files'], {'java': 1, 'python': 0, 'javascript': 1})
            self.assertEqual(info['excluded_language_files']['javascript'], 1)

    def test_include_only_reports_every_omitted_file(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.source(p)
            info = self.prepare(p, {'schema_version': 1, 'include_paths': ['app']})
            self.assertEqual(info['files_in_scope'], 1)
            self.assertEqual(info['excluded_files_total'], 2)
            self.assertEqual({r['path'] for r in info['excluded_files']}, {'vendor/lib.js', 'vendor2/own.js'})

    def test_invalid_or_empty_scopes_fail_before_a_scanner_can_report_success(self):
        cases = [
            {'schema_version': True},
            {'schema_version': 1, 'include_paths': []},
            {'schema_version': 1, 'include_paths': ['../outside']},
            {'schema_version': 1, 'include_paths': ['/etc']},
            {'schema_version': 1, 'include_paths': ['app/**']},
            {'schema_version': 1, 'include_paths': ['missing']},
            {'schema_version': 1, 'exclude_paths': [{'path': 'vendor', 'reason': ''}]},
            {'schema_version': 1, 'exclude_paths': [{'path': 'missing', 'reason': 'typo'}]},
            {'schema_version': 1, 'exclude_paths': [{'path': '.', 'reason': 'all'}]},
            {'schema_version': 1, 'include_paths': ['app'],
             'exclude_paths': [{'path': 'app', 'reason': 'nothing left'}]},
        ]
        for config in cases:
            with self.subTest(config=config), tempfile.TemporaryDirectory() as folder:
                p = Path(folder)
                self.source(p)
                with self.assertRaises(ValueError):
                    self.prepare(p, config)
                self.assertFalse((p / 'selected').exists())

    def test_source_and_config_symlinks_are_not_followed(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            self.source(p)
            (p / 'source/link.java').symlink_to(p / 'source/app/App.java')
            with self.assertRaises(ValueError):
                self.prepare(p, {'schema_version': 1})
            (p / 'source/link.java').unlink()
            (p / 'scope.json').unlink()
            (p / 'real.json').write_text('{"schema_version":1}')
            (p / 'scope.json').symlink_to(p / 'real.json')
            with self.assertRaises(OSError):
                prepare_scope(p / 'source', p / 'selected', p / 'scope.json')
