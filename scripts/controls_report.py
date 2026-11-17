"""Draft regulatory traceability, strictly separate from technical findings.

No scanner result or matrix flag is a legal compliance verdict.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlparse

from render_report import safe
from validate_reports import validate
from language_profiles import coverage

ROOT = Path(__file__).resolve().parents[1]


def validate_matrix(matrix, catalog):
    if not isinstance(matrix, dict) or type(matrix.get('schema_version')) is not int or matrix.get('schema_version') != 1 or matrix.get('status') != 'draft':
        raise ValueError('Only the draft matrix format is supported')
    documents = matrix.get('documents')
    controls = matrix.get('controls')
    if not isinstance(documents, list) or not documents or not isinstance(controls, list) or not controls:
        raise ValueError('Missing documents or controls')
    doc_ids = set()
    for doc in documents:
        if not isinstance(doc, dict) or not isinstance(doc.get('official_url'), str):
            raise ValueError('Invalid document metadata')
        id = doc.get('document_id')
        address = doc['official_url']
        url = urlparse(address)
        if url.username or url.password or any(c in address for c in '\r\n()[]'):
            raise ValueError('Invalid official URL')
        if not isinstance(id, str) or not id or id in doc_ids or url.scheme != 'https' or not url.netloc:
            raise ValueError('Invalid document reference')
        doc_ids.add(id)
    ids = set()
    for control in controls:
        if not isinstance(control, dict):
            raise ValueError('Invalid control metadata')
        id = control.get('control_id')
        if not isinstance(id, str) or not id or id in ids:
            raise ValueError('Invalid control id')
        ids.add(id)
        if not control.get('document_refs') or not set(control['document_refs']) <= doc_ids:
            raise ValueError('Unknown document')
        if control.get('applicability') != 'requires_expert' or control.get('review_status') != 'draft':
            raise ValueError('Expert-approved applicability is not implemented by this draft evaluator')
        scanner = control.get('scanner')
        if scanner not in (None, 'semgrep', 'trivy', 'gitleaks'):
            raise ValueError('Unknown scanner')
        rules = control.get('rule_ids')
        if not isinstance(rules, list) or any(not isinstance(x, str) for x in rules):
            raise ValueError('Invalid rule ids')
        if scanner == 'semgrep' and (not rules or not set(rules) <= set(catalog['rules'])):
            raise ValueError('Unknown local SAST rule')
        if scanner in ('trivy', 'gitleaks') and rules != ['*']:
            raise ValueError('External scanner rule selectors must use the explicit wildcard')
        if scanner is None and (control.get('verification_type') != 'manual' or rules):
            raise ValueError('Manual control cannot pretend to be an automated rule')
    return matrix


def scanner_evidence(folder, manifest, name):
    state = manifest.get('scanners', {}).get(name, {})
    if name == 'trivy' and manifest.get('profile') == 'fast' and state.get('status') == 'skipped_profile':
        return dict(status='not_checked', reason='skipped_fast_profile', findings_in_report=None), []
    if state.get('status') != 'complete':
        return dict(status='not_checked', reason='scanner_incomplete', findings_in_report=None), []
    raw = (folder / (name + '.json')).read_bytes()
    data = json.loads(raw)
    validate(name, data)
    if name == 'semgrep' and manifest.get('languages'):
        coverage(data, manifest['languages'])
    refs = []
    if name == 'semgrep':
        refs = [(x['check_id'].split('.')[-1], f'/results/{i}') for i, x in enumerate(data['results'])]
    elif name == 'trivy':
        for i, result in enumerate(data.get('Results', [])):
            refs += [(x['VulnerabilityID'], f'/Results/{i}/Vulnerabilities/{j}')
                     for j, x in enumerate(result.get('Vulnerabilities') or [])]
    else:
        refs = [(x['RuleID'], f'/{i}') for i, x in enumerate(data)]
    return dict(status='complete', report=name + '.json', sha256=hashlib.sha256(raw).hexdigest(), findings_in_report=len(refs)), refs


def evaluate(folder, matrix_path):
    matrix = json.loads(matrix_path.read_text())
    catalog = json.loads((ROOT / 'rules/catalog.json').read_text())
    validate_matrix(matrix, catalog)
    manifest = json.loads((folder / 'run.json').read_text())
    if not isinstance(manifest, dict) or not isinstance(manifest.get('snapshot'), dict) or not isinstance(manifest.get('scanners'), dict):
        raise ValueError('Invalid manifest')
    if not all(isinstance(value, dict) for value in manifest['scanners'].values()):
        raise ValueError('Invalid scanner state')
    if not isinstance(manifest.get('git', {}), dict):
        raise ValueError('Invalid source identity')
    if manifest.get('profile') not in ('fast', 'full'):
        raise ValueError('Unknown profile')
    selected = ('semgrep', 'gitleaks') if manifest['profile'] == 'fast' else ('semgrep', 'trivy', 'gitleaks')
    if manifest.get('status') == 'complete' and any(manifest['scanners'].get(name, {}).get('status') != 'complete' for name in selected):
        raise ValueError('Incomplete scanner evidence')
    if not isinstance(manifest.get('run_id'), str) or not manifest['run_id']:
        raise ValueError('Missing run identity')
    for digest in (manifest.get('rules_sha256'), manifest.get('snapshot', {}).get('sha256')):
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('Missing evidence digest')
    scanners = {name: scanner_evidence(folder, manifest, name) for name in ('semgrep', 'trivy', 'gitleaks')}
    output = dict(schema_version=1, matrix_version=matrix['matrix_version'],
                  matrix_sha256=hashlib.sha256(matrix_path.read_bytes()).hexdigest(),
                  generated_at=datetime.now(timezone.utc).isoformat(), run_id=manifest['run_id'],
                  source_commit=manifest.get('git', {}).get('commit'), snapshot_sha256=manifest['snapshot']['sha256'],
                  rules_sha256=manifest['rules_sha256'], scan_status=manifest.get('status'),
                  legal_assessment='requires_expert', legal_compliance_established=False,
                  project_classification=matrix['project_classification'], controls=[])
    for control in matrix['controls']:
        result = dict(control_id=control['control_id'], title=control['title'],
                      normative_status='requires_expert', binding_status=control['review_status'],
                      document_refs=control['document_refs'], document_version=control['document_version'],
                      clause=control['clause'], normative_requirement=control['normative_requirement'],
                      control_procedure=control['control_procedure'], scanner=control['scanner'],
                      verification_type=control['verification_type'], acceptance_criteria=control['acceptance_criteria'],
                      applicability=control['applicability'],
                      rule_ids=control['rule_ids'])
        if control['scanner'] is None:
            result.update(technical_status='manual_review_required', findings_count=None, evidence=None)
        else:
            evidence, refs = scanners[control['scanner']]
            selectors = set(control['rule_ids'])
            selected = [(rule, pointer) for rule, pointer in refs if '*' in selectors or rule in selectors]
            complete = evidence['status'] == 'complete'
            if control['scanner'] == 'semgrep' and manifest.get('java_security_profile') == 'priority':
                if any(catalog['rules'][id].get('language', 'java') == 'java'
                       and catalog['rules'][id].get('profile', 'standard') != 'priority' for id in selectors):
                    complete = False
                    evidence = dict(evidence, status='not_checked', reason='control_rules_not_enabled')
            status = ('findings_to_review' if selected else 'completed_no_findings') if complete else 'not_checked'
            result.update(technical_status=status, findings_count=len(selected) if complete else None,
                          evidence=dict(evidence, pointers=[p for _, p in selected[:50]],
                                        pointers_omitted=max(0, len(selected) - 50)))
        output['controls'].append(result)
    return matrix, output


def write_report(folder, matrix_path=None):
    matrix_path = matrix_path or ROOT / 'controls/controls_kz.json'
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    try:
        matrix, output = evaluate(folder, matrix_path)
        labels = {'findings_to_review': 'Есть предположения — проверить',
                  'completed_no_findings': 'Технически выполнено, находок нет',
                  'not_checked': 'Не проверено', 'manual_review_required': 'Нужна ручная проверка'}
        lines = ['# ИБ РК — черновик трассировки контролей', '',
                 '**Юридическое соответствие не установлено. Все нормативные привязки требуют эксперта.**', '',
                 'Номера пунктов, требования и применимость не утверждены; это проект матрицы, а не заключение о соблюдении законодательства.', '',
                 f"Запуск: {safe(output['run_id'])}. Матрица: {safe(output['matrix_version'])}.", '',
                 f"Состояние сканирования: {safe(output['scan_status'])}. Снимок SHA-256: {output['snapshot_sha256']}.", '',
                 'Кандидат нормативного источника → процедура → правило → предположение → JSON Pointer и SHA-256 отчёта.', '',
                 '| Контроль | Технический результат | Находок | Нормативная оценка |',
                 '| --- | --- | --- | --- |']
        for result in output['controls']:
            count = result['findings_count'] if result['findings_count'] is not None else '—'
            lines.append(f"| {safe(result['control_id'])}: {safe(result['title'])} | {labels[result['technical_status']]} | {count} | Требуется эксперт |")
        lines += ['', '## Доказательства', '',
                  'Структурированные связи и хеши: controls-kz.json. JSON Pointer относится к исходному отчёту сканера этого запуска; значения секретов и фрагменты кода сюда не копируются. Исходные отчёты не включаются в CI-артефакты.', '',
                  'Один результат может относиться к нескольким контролям; суммировать строки как уникальные уязвимости нельзя.', '',
                  '## Источники для экспертной проверки', '']
        for document in matrix['documents']:
            # Official URLs are local trusted matrix data, never scanner-provided links.
            lines += [f"- [{safe(document['title'])}]({document['official_url']}) — {safe(document['notes'])}"]
        lines += ['', f"Дата проверки карточек/ссылок: {safe(matrix['sources_reviewed_on'])}. Полные актуальные тексты и применимость не подтверждены.", '',
                  'Дальше эксперт определяет категорию объекта и редакцию документа, заполняет точное требование/пункт, проверяет применимость и дополнительные организационные доказательства. Зелёный CI не заменяет эту работу.', '']
        code = 0 if output['scan_status'] == 'complete' else 2
    except (OSError, ValueError, KeyError, TypeError):
        code = 2
        output = dict(schema_version=1, legal_assessment='requires_expert', legal_compliance_established=False,
                      scan_status='not_checked', error='invalid_matrix_or_evidence')
        lines = ['# ИБ РК — трассировка', '', '**НЕ ПРОВЕРЕНО: матрица или доказательства отсутствуют/некорректны.**', '',
                 'Юридическое соответствие не установлено.', '']
    for name, text in [('controls-kz.json', json.dumps(output, ensure_ascii=False, indent=2) + '\n'),
                       ('controls-kz.md', '\n'.join(lines))]:
        path = folder / name
        path.write_text(text)
        path.chmod(0o600)
    return code


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, default=Path('reports'))
    parser.add_argument('--matrix', type=Path, default=ROOT / 'controls/controls_kz.json')
    args = parser.parse_args()
    code = write_report(args.reports, args.matrix)
    print('Нормативная трассировка: draft, требуется эксперт' if code == 0 else 'Нормативная трассировка: не проверено')
    sys.exit(code)
