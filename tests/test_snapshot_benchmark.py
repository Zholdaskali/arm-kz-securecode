import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/benchmark_snapshot.py'


class SnapshotBenchmarkTests(unittest.TestCase):
    def test_repeated_runs_preserve_digest_and_remove_snapshots(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            source = p / 'source'
            source.mkdir()
            (source / 'app.py').write_text('print(1)\n')
            workspace = p / 'workspace'
            r = subprocess.run([sys.executable, str(SCRIPT), '--source', str(source),
                '--workspace', str(workspace), '--runs', '2'], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            self.assertEqual(len(data['runs']), 2)
            self.assertTrue(data['identical_snapshots'])
            self.assertEqual(data['runs'][0]['sha256'], data['runs'][1]['sha256'])
            self.assertEqual(data['runs'][0]['bytes'], 9)
            self.assertTrue(all(row['snapshot_seconds'] >= 0 for row in data['runs']))
            self.assertFalse(list(workspace.iterdir()))

    def test_workspace_inside_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'app.py').write_text('print(1)\n')
            r = subprocess.run([sys.executable, str(SCRIPT), '--source', str(p),
                '--workspace', str(p / 'nested')], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertFalse((p / 'nested').exists())
