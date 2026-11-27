"""Export an evidence-bound central report without source, secrets or free-text API fields."""
from securecode.rules.community_rules import load_catalog, guidance as rule_guidance
import argparse
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path

from securecode.integrations.defectdojo.dojo_client import Client, DojoError
from securecode.reporting.render_report import RULE_CATALOG

ACTIONS = {'N': 'new', 'C': 'fixed', 'R': 'reappeared', 'U': 'open'}
FINDING_FIELDS = ('id', 'test', 'vuln_id_from_tool', 'severity', 'file_path', 'line',
                  'component_name', 'component_version', 'vulnerability_ids', 'verified', 'duplicate')
LIMITATIONS = [
    'Находки — предположения для проверки; отсутствие находок не доказывает безопасность.',
    'Статусы получены из DefectDojo на дату выгрузки и могут отличаться от состояния в исходном коммите.',
    'Нормативная матрица — draft; применимость и пункты требуют экспертного подтверждения.',
    'История ниже отражает импорты; ручные изменения и согласования смотрите в аудите DefectDojo.',
]


def summarize(findings, imports):
    history, latest = [], {}
    for row in sorted(imports, key=lambda x: x['id']):
        actions = []
        for action in row.get('test_import_finding_action_set', []):
            name = ACTIONS.get(action['action'], 'unknown')
            actions.append(dict(finding=action['finding'], action=name))
            latest[action['finding']] = name
        history.append(dict(id=row['id'], test=row['test'], commit=row.get('commit_hash'),
            date=row.get('created'), actions=actions))
    rows = []
    for finding in findings:
        row = {key: finding.get(key) for key in FINDING_FIELDS}
        if finding.get('risk_accepted'):
            state = 'accepted_risk'
        elif finding.get('false_p'):
            state = 'false_positive'
        elif finding.get('is_mitigated'):
            state = 'fixed'
        elif not finding.get('active'):
            state = 'inactive'
        else:
            state = latest.get(finding['id'], 'open')
        rule_id = str(row.get('vuln_id_from_tool') or '')
        row['review'] = rule_guidance(rule_id, RULE_CATALOG).get('review',
            'Проверьте контекст, используемую версию и применимость находки; согласуйте исправление или исключение.')
        row['state'] = state
        row['assessment'] = 'requires_review' if not finding.get('verified') else 'verified_in_dojo'
        rows.append(row)
    return dict(findings=rows, history=history)


def html_report(data):
    def esc(value):
        return html.escape(str(value if value is not None else '—'))
    states = dict(new='Новая', open='Открыта', fixed='Исправлена', reappeared='Повторно обнаружена',
        accepted_risk='Риск принят', false_positive='Ложное срабатывание', inactive='Неактивна')
    parts = ['<!doctype html><html lang="ru"><meta charset="utf-8"><title>SecureCode — центральный отчёт</title><h1>SecureCode — центральный отчёт</h1>',
        '<p>Потенциальные проблемы требуют проверки. Юридическое соответствие не установлено.</p><dl>']
    for key, label in (('project_id', 'Проект'), ('branch', 'Ветка'), ('scanned_commit', 'Проверенный коммит'),
                       ('scan_date', 'Дата проверки'), ('generated_at', 'Дата выгрузки'), ('import_status', 'Статус импорта')):
        parts.append('<dt>' + label + '</dt><dd>' + esc(data.get(key)) + '</dd>')
    parts.append('</dl><h2>Проверки</h2><ul>')
    for scanner, state in data.get('checks', {}).items():
        parts.append('<li>' + esc(scanner) + ': ' + esc(state) + '</li>')
    parts.append('</ul><h2>Находки для проверки</h2><table><thead><tr><th>ID</th><th>Правило / CVE</th><th>Важность</th><th>Место / пакет</th><th>Статус</th><th>Проверка экспертом</th><th>Что проверить</th></tr></thead><tbody>')
    for finding in data['findings']:
        location = (str(finding.get('file_path') or finding.get('component_name') or '—') +
            ':' + str(finding.get('line') or finding.get('component_version') or '—'))
        values = (finding['id'], finding.get('vuln_id_from_tool') or finding.get('vulnerability_ids'),
            finding.get('severity'), location, states.get(finding['state'], finding['state']),
            'Подтверждено в DefectDojo' if finding.get('verified') else 'Требуется', finding.get('review'))
        parts.append('<tr>' + ''.join('<td>' + esc(v) + '</td>' for v in values) + '</tr>')
    parts.append('</tbody></table><h2>Ограничения</h2><ul>')
    parts.extend('<li>' + esc(v) + '</li>' for v in data.get('limitations', LIMITATIONS))
    parts.append('</ul><details><summary>История импортов, нормативная матрица и доказательства</summary><pre>')
    parts.append(esc(json.dumps(data, ensure_ascii=False, indent=2)))
    parts.append('</pre></details></html>\n')
    return ''.join(parts)


def collect(client, reports):
    receipt = json.loads((reports / 'dojo-import.json').read_text())
    manifest = json.loads((reports / 'run.json').read_text())
    if receipt['source_commit'] != manifest['git']['commit']:
        raise ValueError('receipt and evidence commit mismatch')
    product = client.request(f"products/{int(receipt['product_id'])}/")
    findings, imports, tests = [], [], []
    for record in receipt['imports']:
        if record['status'] != 'imported':
            continue
        test_id = int(record['test_id'])
        test = client.request(f'tests/{test_id}/')
        engagement = client.request(f"engagements/{int(test['engagement'])}/")
        if engagement['product'] != product['id'] or test['branch_tag'] != receipt['branch']:
            raise ValueError('central test does not match receipt scope')
        tests.append(dict(id=test_id, scanner=record['scanner'], current_commit=test['commit_hash']))
        findings.extend(client.list('findings', test=test_id))
        imports.extend(client.list('test_imports', test=test_id))
    result = summarize(findings, imports)
    result.update(schema_version=1, generated_at=datetime.now(timezone.utc).isoformat(),
        project_id=receipt['project_id'], product_id=product['id'], branch=receipt['branch'],
        scanned_commit=receipt['source_commit'], scan_date=manifest['started_at'],
        checks=receipt['checks'], import_status=receipt['status'], tests=tests,
        rules_sha256=manifest['rules_sha256'], snapshot_sha256=manifest['snapshot']['sha256'],
        limitations=LIMITATIONS)
    # Locally generated technical matrix report; no normative claims are added here.
    result['controls'] = json.loads((reports / 'controls-kz.json').read_text())
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--url', default='http://127.0.0.1:8088')
    parser.add_argument('--token-file', type=Path)
    parser.add_argument('--ca-file')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ValueError('new output directory required')
        token = args.token_file.read_text() if args.token_file else os.environ['SECURECODE_DOJO_TOKEN']
        result = collect(Client(args.url, token, args.ca_file), args.reports)
        args.output.mkdir(parents=True, mode=0o700)
        (args.output / 'central-report.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        (args.output / 'central-report.html').write_text(html_report(result))
        print('Central report written to ' + str(args.output))
    except (OSError, ValueError, KeyError, TypeError, DojoError):
        parser.exit(2, 'Central report failed: verify evidence, scope and API access.\n')
