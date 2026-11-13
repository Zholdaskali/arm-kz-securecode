"""Opt-in real scanners + local Dojo lifecycle proof. Creates only synthetic repos.
Run: python3 tests/live_dojo_acceptance.py
Requires scripts/setup_dojo.py and scanner images/databases already available.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from dojo_client import Client
from dojo_import import project_config, sync
from setup_dojo import STATE


def command(*args, cwd=None):
    return subprocess.run(list(args), cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def findings(client, product):
    return {f['id']: (f['active'], f['is_mitigated']) for f in client.list('findings', test__engagement__product=product) if not f['duplicate']}


def run():
    base = ROOT / 'reports' / ('dojo-acceptance-' + str(int(time.time())))
    base.mkdir(mode=0o700)
    client = Client('http://127.0.0.1:8088', (STATE / 'ci-token').read_text())
    assert [p['name'] for p in client.list('product_types')] == ['SecureCode'], 'CI scope is not isolated'
    results = []
    for language in ('java', 'python'):
        repo = base / (language + '-source')
        shutil.copytree(ROOT / 'tests/fixtures/production-like', repo)
        if language == 'python':
            shutil.rmtree(repo / 'src')
            (repo / 'app.py').write_text('import hashlib\n\ndef document_digest(data):\n    return hashlib.md5(data).hexdigest()\n')
        original = {p.relative_to(repo): p.read_bytes() for p in repo.rglob('*') if p.is_file()}
        command('git', 'init', '-b', 'main', str(repo))
        command('git', 'config', 'user.email', 'pilot@localhost', cwd=repo)
        command('git', 'config', 'user.name', 'SecureCode synthetic pilot', cwd=repo)
        project = project_config(ROOT / 'config/projects.json', language + '-pilot')
        branch = base.name  # separate acceptance history; never closes a real baseline
        previous_ids = None
        for stage in ('initial', 'fixed', 'reappeared'):
            if stage == 'fixed':
                for name in original:
                    p = repo / name
                    if p.suffix == '.java':
                        p.write_text(p.read_text().replace('"MD5"', '"SHA-256"'))
                    elif p.suffix == '.py':
                        p.write_text(p.read_text().replace('hashlib.md5', 'hashlib.sha256'))
                    elif p.name == 'pom.xml':
                        p.write_text('<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>clean</artifactId><version>1</version></project>')
                    else:
                        p.write_text('# synthetic secret removed\n')
            elif stage == 'reappeared':
                for name, data in original.items():
                    (repo / name).write_bytes(data)
            command('git', 'add', '.', cwd=repo)
            command('git', 'commit', '-m', stage, cwd=repo)
            sha = command('git', 'rev-parse', 'HEAD', cwd=repo)
            report = base / (language + '-' + stage)
            print(language, stage, 'scanning', flush=True)
            command(sys.executable, str(ROOT / 'scripts/check_application.py'), '--source', str(repo), '--commit', sha, '--output', str(report))
            receipt = sync(client, report, project, branch)
            assert receipt['status'] == 'complete', receipt
            tests = [r['test_id'] for r in receipt['imports']]
            assert len(tests) == 3 and all(tests), tests
            # Restrict assertions to the three tests for this acceptance branch.
            selected = {f['id']: (f['active'], f['is_mitigated']) for f in client.list('findings', test__engagement__product=receipt['product_id']) if f['test'] in tests and not f['duplicate']}
            assert selected, 'No control findings imported'
            if previous_ids is None:
                previous_ids = set(selected)
                assert all(active and not fixed for active, fixed in selected.values()), selected
                again = sync(client, report, project, branch)
                assert [r['test_id'] for r in again['imports']] == tests, 'Reimport created new tests'
                repeated = {f['id'] for f in client.list('findings', test__engagement__product=receipt['product_id']) if f['test'] in tests and not f['duplicate']}
                assert repeated == previous_ids, 'Reimport created duplicate findings'
            else:
                assert set(selected) == previous_ids, 'Lifecycle lost finding identity'
                assert all((not active and fixed) if stage == 'fixed' else (active and not fixed) for active, fixed in selected.values()), selected
            results.append(dict(project=project['id'], stage=stage, commit=sha, tests=tests,
                findings=[dict(id=i, active=v[0], mitigated=v[1]) for i,v in selected.items()]))
            print(language, stage, 'verified:', len(selected), 'findings', flush=True)
        for test_id in tests:
            history = client.list('test_imports', test=test_id)
            actions = {a['action'] for h in history for a in h['test_import_finding_action_set']}
            assert {'N', 'C', 'R'} <= actions, 'Native history is incomplete'
        broken = base / (language + '-injected-failure')
        shutil.copytree(report, broken)
        (broken / 'raw/semgrep.json').unlink()
        raw = json.loads((broken / 'raw/trivy.json').read_text())
        raw['Results'] = []
        (broken / 'raw/trivy.json').write_text(json.dumps(raw))
        failed = sync(client, broken, project, branch)
        assert failed['status'] == 'incomplete'
        assert not any(x['close_old_findings'] for x in failed['imports'])
        after = {f['id']: (f['active'], f['is_mitigated']) for f in client.list('findings', test__engagement__product=receipt['product_id']) if f['test'] in tests and not f['duplicate']}
        assert set(after) == previous_ids and all(a and not m for a,m in after.values()), 'Incomplete scan closed findings'
        print(language, 'injected failure preserved open findings', flush=True)
    (base / 'acceptance.json').write_text(json.dumps(dict(status='passed', results=results), indent=2))
    print('Acceptance evidence:', base / 'acceptance.json', flush=True)


if __name__ == '__main__':
    run()
