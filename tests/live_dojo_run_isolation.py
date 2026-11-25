"""Explicit local acceptance: imports synthetic reports into a separate test product."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests'))
from dojo_client import Client
from dojo_import import sync
from test_dojo_import import DojoImportTests


def run():
    token = (ROOT / 'infra/defectdojo/.state/ci-token').read_text()
    def client():
        return Client('http://127.0.0.1:8088', token)
    batch = uuid.uuid4().hex[:10]
    project = dict(id='ui-acceptance-' + batch, name='ТЕСТ: изоляция отчётов ' + batch,
                   repository='https://example.org/securecode/synthetic-fixtures',
                   default_branch='main', responsible_team='SecureCode test', source_path='.', languages=['java'])
    def one(index):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            DojoImportTests().fixture(folder)
            manifest = json.loads((folder / 'run.json').read_text())
            manifest['run_id'] = 'ui-' + batch + '-' + str(index)
            manifest['git'].update(author='Тестовый автор', subject='ТЕСТ изоляции ' + str(index))
            manifest['ci'] = {'actor': 'synthetic-test'}
            (folder / 'run.json').write_text(json.dumps(manifest))
            receipt = sync(client(), folder, project, 'main')
            assert receipt['status'] == 'complete', receipt
            return receipt
    receipts = [one(0), one(1)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts.extend(pool.map(one, (2, 3)))
    tests = [item['test_id'] for receipt in receipts for item in receipt['imports']]
    assert len(tests) == len(set(tests)) == 12, tests
    for test_id in tests:
        data = client().request(f'tests/{test_id}/')
        meta = json.loads(data['description'].split('\n', 1)[1])
        assert meta['author'] == 'Тестовый автор'
        assert meta['subject'].startswith('ТЕСТ изоляции')
    for receipt in receipts:
        for item in receipt['imports']:
            findings = client().list('findings', test=item['test_id'])
            assert len(findings) == item['findings'], (item['scanner'], len(findings), item['findings'])
            assert not any(f['duplicate'] for f in findings), 'Cross-run deduplication changed snapshot'
    result = {'status': 'passed', 'product_id': receipts[0]['product_id'], 'sequential_runs': 2,
              'parallel_runs': 2, 'separate_tests': tests, 'synthetic': True}
    out = ROOT / 'reports/dojo-ui';out.mkdir(parents=True, exist_ok=True)
    (out / 'isolation-acceptance.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    run()
