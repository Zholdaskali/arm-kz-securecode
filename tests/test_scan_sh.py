"""End-to-end lifecycle regression using a fake Docker executable."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ScanScriptTests(unittest.TestCase):
    def test_parallel_waits_for_every_scanner_before_reporting_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            shutil.copytree(ROOT / 'scripts', p / 'scripts', ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(ROOT / 'securecode', p / 'securecode', ignore=shutil.ignore_patterns('__pycache__'))
            (p / 'rules/community/java').mkdir(parents=True)
            (p / 'rules/community/java/test.yaml').write_text('rules: []')
            (p / 'config').mkdir()
            import hashlib
            fixture_lock = {'commit': 'a'*40, 'repository': 'fixture', 'selection': 'fixture',
                'files': {'java/test.yaml': hashlib.sha256(b'rules: []').hexdigest()}}
            (p / 'config/community-rules.lock.json').write_text(json.dumps(fixture_lock))
            shutil.copyfile(ROOT / 'config/opengrep.lock.json', p / 'config/opengrep.lock.json')
            shutil.copyfile(ROOT / 'config/retired-semgrep-rule-ids.json', p / 'config/retired-semgrep-rule-ids.json')
            shutil.copytree(ROOT / 'controls', p / 'controls')
            (p / 'bin').mkdir()
            (p / 'source').mkdir()
            (p / 'source/App.java').write_text('class App {}')
            (p / 'compose.yaml').write_text('')
            docker = p / 'bin/docker'
            docker.write_text('#!' + sys.executable + '\n' + '''import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
if 'config' in args:
    print(json.dumps({'services': {name: {'image': 'fixture@sha256:test', 'volumes': [
        {'target': '/src', 'source': os.environ['TEST_SOURCE']}]} for name in ('semgrep','trivy','gitleaks')}}))
    sys.exit(0)
if 'run' not in args:
    sys.exit(0)
name = args[args.index('--name') + 2] if '--name' in args else args[-1]
if name == 'trivy-cache-init':
    sys.exit(0)
time.sleep(0.1 if name == 'trivy' else 0.01)
folder = Path(os.environ['REPORTS_DIR'])
assert folder not in Path(os.environ['SOURCE_DIR']).parents
assert folder != Path(os.environ['SOURCE_DIR'])
if os.environ.get('TEST_SCOPE_EXPECTED'):
    assert (Path(os.environ['SOURCE_DIR']) / 'bundled.js').exists() == (name != 'semgrep')
scanned = ['/src/' + f.relative_to(Path(os.environ['SOURCE_DIR'])).as_posix()
           for f in Path(os.environ['SOURCE_DIR']).rglob('*') if f.suffix in ('.java', '.js', '.py')]
data = {
 'semgrep': {'version': '2.0.0', 'results': [], 'errors': [], 'paths': {'scanned': scanned}},
 'trivy': {'SchemaVersion': 2, 'ArtifactType': 'filesystem', 'ArtifactName': '/src'},
 'gitleaks': [{'RuleID': 'demo', 'File': '/src/file.txt', 'StartLine': 1, 'Secret': 'REDACTED', 'Match': 'REDACTED'}]
}[name]
(folder / (name + '.json')).write_text(json.dumps(data))
sys.exit({'semgrep': int(os.environ.get('TEST_SEMGREP_EXIT', '2')), 'trivy': 0, 'gitleaks': 10}[name])
''')
            docker.chmod(0o700)
            result = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                                    env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                                             TEST_SOURCE=str(p / 'source'), SCAN_MODE='parallel'),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            data = json.loads((p / 'reports/run.json').read_text())
            self.assertEqual(data['scanners']['semgrep']['status'], 'technical_error')
            self.assertEqual(data['scanners']['trivy']['status'], 'complete')
            self.assertEqual(data['scanners']['gitleaks']['exit_code'], 10)
            self.assertIn('Сканирование неполное', (p / 'reports/review.md').read_text())
            self.assertEqual((p / 'reports').stat().st_mode & 0o777, 0o700)
            self.assertEqual((p / 'reports/trivy.json').stat().st_mode & 0o777, 0o600)
            self.assertFalse((p / 'reports/.scan-lock').exists())
            phases = data.get('phase_seconds', {})
            self.assertTrue({'preflight', 'snapshot', 'scanner_setup', 'scanning',
                             'snapshot_cleanup', 'reporting', 'publication'} <= phases.keys())
            self.assertTrue(all(value >= 0 for value in phases.values()))
            self.assertGreaterEqual(phases['scanning'], 0.1)
            self.assertGreaterEqual(data['seconds'] + 0.01, sum(phases.values()))
            # Optional bytecode must stay visibly unchecked without failing ordinary scans.
            clean = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                         TEST_SOURCE=str(p / 'source'), TEST_SEMGREP_EXIT='0', JAVA_BYTECODE_DIR=''),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            completed = json.loads((p / 'reports/run.json').read_text())
            self.assertEqual(completed['status'], 'complete')
            self.assertEqual(completed['scanners']['findsecbugs']['status'], 'not_configured')
            (p / 'source/bundled.js').write_text('var thirdParty = 1;')
            (p / 'scope.json').write_text(json.dumps({'schema_version': 1,
                'include_paths': ['.'], 'exclude_paths': [
                    {'path': 'bundled.js', 'reason': 'Prebuilt third-party bundle'}]}))
            scoped = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                    TEST_SOURCE=str(p / 'source'), TEST_SEMGREP_EXIT='0', JAVA_BYTECODE_DIR='',
                    TEST_SCOPE_EXPECTED='1', SAST_SCOPE_FILE=str(p / 'scope.json')),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(scoped.returncode, 0, scoped.stdout + scoped.stderr)
            scoped_run = json.loads((p / 'reports/run.json').read_text())
            self.assertEqual(scoped_run['languages'], ['java'])
            self.assertEqual(scoped_run['snapshot']['language_files']['javascript'], 1)
            self.assertEqual(scoped_run['sast_scope']['excluded_language_files']['javascript'], 1)
            self.assertEqual(scoped_run['sast_scope']['excluded_files'][0]['path'], 'bundled.js')
            self.assertIn('Prebuilt third-party bundle', (p / 'reports/review.md').read_text())
            self.assertFalse(list((p / 'reports/sast-snapshots').iterdir()))
            (p / 'source/own.js').write_text('var firstParty = 1;')
            (p / 'scope.json').write_text(json.dumps({'schema_version': 1, 'include_paths': ['own.js']}))
            js_only = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                    TEST_SOURCE=str(p / 'source'), TEST_SEMGREP_EXIT='0', JAVA_BYTECODE_DIR='',
                    TEST_SCOPE_EXPECTED='1', SAST_SCOPE_FILE=str(p / 'scope.json')),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(js_only.returncode, 0, js_only.stdout + js_only.stderr)
            js_run = json.loads((p / 'reports/run.json').read_text())
            self.assertEqual(js_run['languages'], ['javascript'])
            self.assertEqual(js_run['scanners']['findsecbugs']['status'], 'not_configured')
            self.assertEqual(js_run['scanners']['trivy']['dependency_coverage']['ecosystems']['java']['status'], 'not_checked')
            rejected = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                         TEST_SOURCE=str(p / 'source'), SNAPSHOT_MAX_BYTES='1'),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(rejected.returncode, 2)
            failed = json.loads((p / 'reports/run.json').read_text())
            self.assertEqual(failed['failed_phase'], 'snapshot')
            self.assertIn('snapshot', failed['phase_seconds'])
            self.assertNotIn('scanning', failed['phase_seconds'])
            self.assertFalse((p / 'reports/.scan-lock').exists())


if __name__ == '__main__':
    unittest.main()
