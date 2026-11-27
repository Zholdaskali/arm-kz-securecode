"""Public entrypoints and release integrity after moving implementations by domain."""
import importlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'scripts'))


class PackageStructureTests(unittest.TestCase):
    def test_legacy_import_and_domain_import_share_the_same_module(self):
        canonical = importlib.import_module('securecode.integrations.defectdojo.dojo_client')
        self.assertIs(importlib.import_module('dojo_client'), canonical)
        self.assertIs(importlib.import_module('ci_gate'), importlib.import_module('securecode.gate.ci_gate'))

    def test_repository_paths_do_not_depend_on_module_depth(self):
        from securecode.shared.paths import repository_root
        from securecode.scanning.run_scan import ROOT as scan_root
        self.assertEqual(repository_root(), ROOT)
        self.assertEqual(scan_root, ROOT)

    def test_cli_help_runs_outside_the_repository(self):
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/ci_gate.py'), '--help'],
                                cwd=tempfile.gettempdir(), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, '-m', 'securecode', '--help'], cwd=ROOT,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('scan', result.stdout)

    def test_release_contains_domain_implementation_and_excludes_caches(self):
        from securecode.delivery.release_bundle import build
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('securecode/__init__.py', 'securecode/scanning/run_scan.py',
                         'securecode/__pycache__/x.pyc', 'reports/raw.json', 'source/private.py'):
                path = root / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_text('fixture')
            manifest = build(root, root / 'release.tar.gz')
            self.assertEqual(set(manifest['files']), {'securecode/__init__.py', 'securecode/scanning/run_scan.py'})
