"""Lab commands must select fresh runs and preserve private local files."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1] / 'lab/local-gitlab'
sys.path.insert(0, str(LAB))


class LabCommandsTest(unittest.TestCase):
    def load(self):
        self.assertTrue((LAB / 'manage.py').exists(), 'Missing unified lab command launcher')
        spec = importlib.util.spec_from_file_location('lab_manage', LAB / 'manage.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_help_needs_no_docker_or_state(self):
        m = self.load()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main([]), 0)
        self.assertIn('demo', out.getvalue())
        self.assertIn('results', out.getvalue())

    def test_results_requires_receipt_instead_of_old_pipeline(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'STATE', Path(d)):
            with self.assertRaisesRegex(RuntimeError, 'demo|mr'):
                m.results()

    def test_results_show_exact_run_and_do_not_call_pending_clean(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'STATE', Path(d)):
            (Path(d) / 'demo-last-run.json').write_text(json.dumps({'project': 2, 'pipeline': 73}))
            def api(method, path, payload=None):
                self.assertEqual(path, 'projects/2/pipelines/73')
                return {'id': 73, 'status': 'pending', 'web_url': 'http://localhost/p/73'}
            with patch.object(m, 'api', api), contextlib.redirect_stdout(io.StringIO()) as out:
                m.results()
            self.assertIn('pending', out.getvalue())
            self.assertIn('73', out.getvalue())
            self.assertIn('ещё не завершена', out.getvalue())

    def test_busy_lab_refuses_snapshot_mutation(self):
        m = self.load()
        with patch.object(m, 'api', return_value=[{'id': 1}]), self.assertRaisesRegex(RuntimeError, 'pipeline'):
            m.ensure_idle(2)

    def test_demo_records_new_pipeline_and_source_commit(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'STATE', Path(d)), \
                patch.object(m, 'application', return_value=2), patch.object(m, 'sync', return_value='abc123'):
            def api(method, path, payload=None):
                self.assertEqual((method, path, payload), ('POST', 'projects/2/pipeline', {'ref': 'main'}))
                return {'id': 99, 'web_url': 'http://localhost/p/99'}
            with patch.object(m, 'api', api), contextlib.redirect_stdout(io.StringIO()):
                m.launch()
            self.assertEqual(json.loads((Path(d) / 'demo-last-run.json').read_text()),
                             {'project': 2, 'pipeline': 99, 'source_commit': 'abc123'})

    def test_stop_refuses_reused_runner_pid(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'STATE', Path(d)), \
                patch.object(m, 'application', return_value=2), patch.object(m, 'ensure_idle'):
            (Path(d) / 'runner.pid').write_text('1234')
            process = subprocess.CompletedProcess([], 0, stdout='/usr/bin/unrelated-process\n')
            with patch.object(m.subprocess, 'run', return_value=process), \
                    patch.object(m.os, 'kill', side_effect=AssertionError('must not signal unrelated PID')):
                with self.assertRaisesRegex(RuntimeError, 'другому процессу'):
                    m.stop()
            self.assertTrue((Path(d) / 'runner.pid').exists())

    def test_stop_refuses_process_group_pid(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m, 'STATE', Path(d)), \
                patch.object(m, 'application', return_value=2), patch.object(m, 'ensure_idle'):
            (Path(d) / 'runner.pid').write_text('-1')
            with self.assertRaisesRegex(RuntimeError, 'PID'):
                m.stop()

    def test_sync_uses_committed_files_and_preserves_reports_and_history(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / 'root'
            tool = Path(d) / 'tool'
            root.mkdir(); tool.mkdir()
            def git(path, *args):
                return subprocess.check_output(['git', '-c', 'user.name=Test', '-c',
                    'user.email=test@localhost', '-c', 'commit.gpgsign=false', *args], cwd=path)
            for p in (root, tool):
                git(p, 'init', '-q', '-b', 'main')
            (root / 'scan.py').write_text('committed')
            git(root, 'add', '.'); git(root, 'commit', '-qm', 'source')
            sha = git(root, 'rev-parse', 'HEAD').decode().strip()
            (root / 'scan.py').write_text('dirty')
            (root / 'private-token').write_text('never copy')
            (tool / 'obsolete.py').write_text('obsolete')
            git(tool, 'add', '.'); git(tool, 'commit', '-qm', 'old snapshot')
            previous = git(tool, 'rev-parse', 'HEAD').strip()
            (tool / 'reports').mkdir()
            (tool / 'reports/private.json').write_text('preserve')
            self.assertEqual(m.sync_snapshot(root, tool), sha)
            self.assertEqual((tool / 'scan.py').read_text(), 'committed')
            self.assertFalse((tool / 'private-token').exists())
            self.assertFalse((tool / 'obsolete.py').exists())
            self.assertEqual((tool / 'reports/private.json').read_text(), 'preserve')
            self.assertEqual(git(tool, 'rev-parse', 'HEAD^').strip(), previous)
            tracked = git(tool, 'ls-files').decode()
            self.assertNotIn('reports/private.json', tracked)
            first = git(tool, 'rev-parse', 'HEAD')
            m.sync_snapshot(root, tool)
            self.assertEqual(git(tool, 'rev-parse', 'HEAD'), first)
            (tool / 'scan.py').write_text('local integration commit')
            git(tool, 'add', 'scan.py'); git(tool, 'commit', '-qm', 'local integration')
            m.sync_snapshot(root, tool)
            self.assertEqual((tool / 'scan.py').read_text(), 'local integration commit')

    def test_sync_refuses_dirty_snapshot(self):
        m = self.load()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            subprocess.run(['git', 'init', '-q', p], check=True)
            (p / 'local.txt').write_text('do not overwrite')
            subprocess.run(['git', 'add', '.'], cwd=p, check=True)
            subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@localhost',
                            '-c', 'commit.gpgsign=false', 'commit', '-qm', 'initial'], cwd=p, check=True)
            (p / 'local.txt').write_text('local edit')
            with self.assertRaisesRegex(RuntimeError, 'изменения|файлы'):
                m.sync_snapshot(p, p)


    def test_controlled_demo_does_not_reprovision_historical_apps(self):
        m=self.load()
        with tempfile.TemporaryDirectory() as d, patch.object(m,'STATE',Path(d)):
            (Path(d)/'controlled-demo.json').write_text('{}')
            with patch.object(m.subprocess,'run') as run,patch.object(m,'launch') as legacy:
                self.assertEqual(m.main(['demo']),0)
                legacy.assert_not_called()
                self.assertEqual(run.call_args[0][0][-1],'scan')
                self.assertIn('security-demo',run.call_args[0][0][-2])


if __name__ == '__main__':
    unittest.main()
