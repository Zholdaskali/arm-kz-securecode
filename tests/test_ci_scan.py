from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import ci_scan


class CIAdapterTests(unittest.TestCase):
    def test_target_is_any_checkout_but_cannot_escape_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'application'
            ((root / 'backend').resolve()).mkdir(parents=True)
            self.assertEqual(ci_scan.target_path(root, 'backend'), (root / 'backend').resolve())
            with self.assertRaises(ValueError):
                ci_scan.target_path(root, '..')
            (root / 'outside').symlink_to(root.parent, target_is_directory=True)
            with self.assertRaises(ValueError):
                ci_scan.target_path(root, 'outside')

    def test_exports_only_safe_files_and_keeps_policy_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            tool = root / 'tool'
            (tool / 'reports').mkdir(parents=True)
            (root / 'application').mkdir()
            for name in (*ci_scan.EXPORTS, 'semgrep.json'):
                (tool / 'reports' / name).write_text('fixture')
            with patch.object(ci_scan, 'ROOT', tool):
                with patch('ci_scan.subprocess.run', side_effect=[subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)]):
                    code = ci_scan.execute(root / 'application', '.', root / 'export', 'high')
            self.assertEqual(code, 1)
            self.assertEqual({p.name for p in (root / 'export').iterdir()}, set(ci_scan.EXPORTS))
            self.assertEqual((root / 'export').stat().st_mode & 0o777, 0o700)


if __name__ == '__main__':
    unittest.main()
