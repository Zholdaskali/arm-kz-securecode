"""Real scanner/gate acceptance; inert Java files, no compilation or execution.

Run: python3 tests/live_priority_gate.py
Creates private evidence under reports; never installs a real approval policy.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    os.umask(0o077)
    base = ROOT / 'reports' / ('priority-acceptance-' + str(time.time_ns()))
    base.mkdir(parents=True, mode=0o700)
    policy_file = base / 'synthetic-decisions.json'
    evidence = []
    with tempfile.TemporaryDirectory(prefix='securecode-priority-') as directory:
        source = Path(directory)
        code = '''class App {
    void query(jakarta.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        String name = request.getParameter("name");
        db.prepareStatement("SELECT * FROM users WHERE name='" + name + "'");
    }
}
'''
        (source / 'App.java').write_text(code)
        def git(*args):
            return subprocess.check_output(['git', '-c', 'user.name=Acceptance', '-c',
                'user.email=acceptance@localhost', '-c', 'commit.gpgsign=false', *args], cwd=source)
        git('init', '-q', '-b', 'feature/risky'); git('add', '.'); git('commit', '-qm', 'Initial inert SQL trap')
        env = dict(os.environ, JAVA_SECURITY_PROFILE='priority', CI_PROJECT_PATH='acceptance/java',
                   CI_COMMIT_REF_NAME='feature/risky')
        env.pop('CI_MERGE_REQUEST_SOURCE_BRANCH_NAME', None)
        def scan(label):
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/ci_scan.py'),
                '--project-root', str(source), '--output', str(base / label), '--profile', 'fast',
                '--language-profile', 'java', '--mode', 'high'], cwd=ROOT, env=env,
                capture_output=True, text=True)
            (base / (label + '.log')).write_text(result.stdout + result.stderr)
            assert result.returncode == 1, (label, result.returncode)
            return json.loads((ROOT / 'reports/gate-findings.json').read_text())
        def gate(expected, label):
            original = (ROOT / 'reports/semgrep.json').read_bytes()
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/ci_gate.py'),
                '--mode', 'high', '--exceptions-file', str(policy_file)], cwd=ROOT, env=env,
                capture_output=True, text=True)
            assert result.returncode == expected, (label, result.returncode)
            assert (ROOT / 'reports/semgrep.json').read_bytes() == original
            report = json.loads((ROOT / 'reports/gate-findings.json').read_text())
            evidence.append(dict(step=label, exit_code=result.returncode,
                                 findings=len(report['findings']),
                                 nonblocking=sum(r['nonblocking'] for r in report['findings'])))
            print(label + ': OK', flush=True)
            return report
        first = scan('initial')
        assert len(first['findings']) == 1
        policy = {'schema_version': 1, 'decisions': [{
            'fingerprint': first['findings'][0]['fingerprint'],
            'decision_id': 'SYNTHETIC-ACCEPTANCE-ONLY', 'approved_by': 'automated-test-not-team-lead',
            'reason': 'Inert acceptance fixture only; not a real production approval',
            'expires_at': (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}]}
        policy_file.write_text(json.dumps(policy))
        gate(0, 'one-finding-nonblocking-still-visible')
        (source / 'README.md').write_text('Unrelated documentation change\n')
        git('add', '.'); git('commit', '-qm', 'Unrelated change')
        second = scan('unrelated-commit')
        assert second['source_commit'] != first['source_commit']
        gate(0, 'decision-survives-unrelated-commit')
        expired = json.loads(json.dumps(policy)); expired['decisions'][0]['expires_at'] = '2000-01-01T00:00:00Z'
        policy_file.write_text(json.dumps(expired)); gate(1, 'expired-decision-blocks')
        policy_file.write_text(json.dumps({'schema_version': 1, 'decisions': []})); gate(1, 'revoked-decision-blocks')
        policy_file.write_text(json.dumps(policy))
        (source / 'Other.java').write_text(code.replace('class App', 'class Other'))
        git('add', '.'); git('commit', '-qm', 'Another independent inert trap')
        scan('another-finding')
        third = gate(1, 'second-finding-still-blocks')
        assert len(third['findings']) == 2 and sum(r['nonblocking'] for r in third['findings']) == 1
        (source / 'App.java').write_text(code.replace('SELECT *', 'SELECT name'))
        git('add', '.'); git('commit', '-qm', 'Changed reviewed file')
        scan('changed-file')
        fourth = gate(1, 'changed-file-restores-blocking')
        assert not any(r['nonblocking'] for r in fourth['findings'])
    (base / 'acceptance.json').write_text(json.dumps({'status': 'complete', 'steps': evidence}, indent=2))
    print('Evidence:', base.relative_to(ROOT))


if __name__ == '__main__':
    main()
