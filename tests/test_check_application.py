import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/check_application.py'


class ApplicationCheckTests(unittest.TestCase):
    def test_commit_preflight_and_dirty_tree_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'application'
            source.mkdir()
            def git(*args):
                return subprocess.check_output(['git', '-C', str(source), *args], text=True).strip()
            git('init', '-q')
            (source / 'app.py').write_text('print(1)\n')
            (source / '.gitignore').write_text('ignored.py\n')
            git('add', '.')
            git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@localhost', 'commit', '-qm', 'fixture')
            sha = git('rev-parse', 'HEAD')
            command = [sys.executable, str(SCRIPT), '--source', str(source), '--commit', sha,
                       '--output', str(root / 'result'), '--preflight-only']
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(sha, result.stdout)
            self.assertFalse((root / 'result').exists())
            (source / 'untracked.py').write_text('print(2)\n')
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
            self.assertFalse((root / 'result').exists())
            (source / 'untracked.py').unlink()
            (source / 'ignored.py').write_text('print(3)\n')
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
            (source / 'ignored.py').unlink()
            command[command.index('--commit') + 1] = '0' * 40
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)

    def test_existing_results_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            output = p / 'result'
            output.mkdir()
            (output / 'review.md').write_text('keep')
            result = subprocess.run([sys.executable, str(SCRIPT), '--source', str(p),
                '--commit', '0' * 40, '--output', str(output)], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual((output / 'review.md').read_text(), 'keep')
