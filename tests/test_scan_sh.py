"""Exercise Bash exit handling with fake Docker, without running containers."""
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
            (p / 'scripts').mkdir()
            (p / 'bin').mkdir()
            shutil.copy(ROOT / 'scripts/scan.sh', p / 'scripts/scan.sh')
            (p / 'scripts/validate-reports.sh').write_text('''#!/usr/bin/env bash
for name in semgrep trivy gitleaks; do
  test -f "reports/$name.finished" || exit 4
done
''')
            docker = p / 'bin/docker'
            docker.write_text('#!' + sys.executable + '\n' + '''import sys, time
from pathlib import Path
args = sys.argv[1:]
if 'run' not in args:
    sys.exit(0)
if '--entrypoint' in args:
    assert all(Path('reports/' + n + '.finished').exists() for n in ('semgrep', 'trivy', 'gitleaks'))
    Path('reports/review.md').write_text('incomplete report')
    assert '--technical-failure' in args
    sys.exit(0)
name = args[-1]
# Semgrep fails early; Trivy finishes later. Both must be collected.
time.sleep(0.1 if name == 'trivy' else 0.01)
Path('reports/' + name + '.finished').touch()
sys.exit({'semgrep': 2, 'trivy': 0, 'gitleaks': 10}[name])
''')
            docker.chmod(0o700)
            result = subprocess.run(['bash', str(p / 'scripts/scan.sh')],
                                    env=dict(os.environ, PATH=str(p / 'bin') + os.pathsep + os.environ['PATH'],
                                             SCAN_MODE='parallel'), capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('semgrep: техническая ошибка (код 2)', result.stderr)
            self.assertNotIn('gitleaks: техническая ошибка', result.stderr)
            self.assertTrue((p / 'reports/review.md').exists())
            self.assertFalse((p / 'reports/.scan-lock').exists())


if __name__ == '__main__':
    unittest.main()
