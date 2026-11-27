"""CI policy over validated scanner results. Never displays finding contents."""
from securecode.shared.paths import repository_root
import argparse
import json
import os
from pathlib import Path
import sys

from securecode.reporting.validate_reports import validate
from securecode.scanning.language_profiles import coverage
from securecode.scanning.java_bytecode import load_findings
from securecode.scanning.dependency_coverage import describe as describe_dependencies, markdown as dependency_markdown
from securecode.gate.gate_exceptions import identify, apply_decisions
from securecode.reporting.render_report import safe
from securecode.gate.reviewed_rules import approved_rules


def evaluate(folder, mode, project=None, branch=None, policy=None):
    if mode not in ('report', 'high', 'strict', 'reviewed'):
        raise ValueError('unknown policy')
    manifest = json.loads((folder / 'run.json').read_text())
    if manifest.get('status') != 'complete':
        raise ValueError('scan incomplete')
    statuses = manifest.get('scanners', {})
    profile = manifest.get('profile', 'full')
    if profile not in ('fast', 'full'):
        raise ValueError('unknown scan profile')
    selected = ('semgrep', 'gitleaks') if profile == 'fast' else ('semgrep', 'trivy', 'gitleaks')
    if profile == 'fast' and statuses.get('trivy', {}).get('status') != 'skipped_profile':
        raise ValueError('missing explicit SCA skip status')
    if any(statuses.get(name, {}).get('status') != 'complete' for name in selected):
        raise ValueError('scanner incomplete')
    reports = {name: json.loads((folder / (name + '.json')).read_text())
               for name in selected}
    counts = {name: validate(name, data) for name, data in reports.items()}
    if manifest.get('languages'):
        coverage(reports['semgrep'], manifest['languages'])
    approved, approval = approved_rules(manifest) if mode == 'reviewed' else (set(), None)
    semgrep_high = 0
    gate_rows = []
    for item in reports['semgrep']['results']:
        severity = item.get('extra', {}).get('severity')
        if severity not in ('INFO', 'WARNING', 'ERROR'):
            raise ValueError('invalid Semgrep severity')
        try:
            row = identify(item, manifest, project, branch)
        except ValueError:
            row = dict(rule_id=item['check_id'], path=item['path'],
                       line=item['start']['line'], fingerprint=None)
        gate_rows.append(dict(row, severity=severity,
            blocking_eligible=item['check_id'] in approved if mode == 'reviewed' else (severity == 'ERROR' if mode != 'strict' else True)))
    gate_rows = apply_decisions(gate_rows, policy if policy is not None else {'schema_version': 1, 'decisions': []})
    semgrep_high = sum(row['severity'] == 'ERROR' and not row['nonblocking'] for row in gate_rows)
    semgrep_blocking = sum(not row['nonblocking'] for row in gate_rows)
    trivy_high = 0
    for result in reports.get('trivy', {}).get('Results', []):
        for item in result.get('Vulnerabilities') or []:
            severity = item['Severity']
            if severity not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                raise ValueError('invalid Trivy severity')
            trivy_high += severity in ('HIGH', 'CRITICAL')
    bytecode_state = statuses.get('findsecbugs')
    bytecode_high = 0
    if bytecode_state is not None:
        if bytecode_state.get('status') in ('not_configured', 'not_applicable'):
            pass
        else:
            bytecode_rows = load_findings(folder, bytecode_state)
            counts['findsecbugs'] = len(bytecode_rows)
            bytecode_high = sum(row['priority'] == 1 for row in bytecode_rows)
    reviewed_count = sum(row['blocking_eligible'] and not row['nonblocking'] for row in gate_rows)
    candidates = (reviewed_count if mode == 'reviewed' else semgrep_high) + trivy_high + counts['gitleaks'] + bytecode_high
    strict_count = sum(counts.values()) - counts['semgrep'] + semgrep_blocking
    blocked = mode in ('high', 'reviewed') and candidates > 0 or mode == 'strict' and strict_count > 0
    evidence = dict(schema_version=1, project=project, branch=branch,
                    source_commit=manifest.get('git', {}).get('commit'),
                    mode=mode, blocked=bool(blocked), reviewed_policy=approval, findings=gate_rows)
    evidence_path = folder / 'gate-findings.json'
    evidence_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    evidence_path.chmod(0o600)
    lines = ['# SecureCode — CI gate', '', f'Политика: {mode}. Профиль: {profile}.', '',
             '| Сканер | Предположений для ручной проверки |', '| --- | --- |',
             *[f'| {name} | {count} |' for name, count in counts.items()], '',
             f'Кандидатов по порогу high: {candidates}.', '',
             '**Порог политики превышен — требуется разбор находок.**' if blocked else '**Проверка политики пройдена.**', '',
             'Срабатывания не подтверждают уязвимость автоматически. '
             'report не блокирует находки; high блокирует Semgrep ERROR, Trivy HIGH/CRITICAL, '
             'FindSecBugs priority 1 и любой секрет; '
             'strict блокирует любые находки, включая информационные. '
             'reviewed блокирует только согласованный список Java-правил независимо от severity, '
             'Trivy HIGH/CRITICAL, FindSecBugs priority 1 и секреты; прочие SAST-находки остаются для ревью.', '']
    if approval:
        lines += [f"Проверенный Java-список: {approval['version']}; правил: {len(approved)}.",
                  'Это политика запрета конкретных конструкций, а не подтверждение критичности каждого сигнала. '
                  'Не включённые в список ERROR не блокируют в reviewed.', '']
    approved = [row for row in gate_rows if row['nonblocking']]
    lines += [f'Находок Semgrep с действующим исключением из блокировки: {len(approved)}.',
              'Они остаются в исходных результатах и DefectDojo. Severity не понижается. '
              'Fingerprint и решения доступны в gate-findings.json.', '']
    for row in approved:
        decision = row['decision']
        lines += [f'- {safe(row["rule_id"])}: {safe(row["path"])}:{row["line"]}; '
                  f'решение {safe(decision["decision_id"])}; согласовал {safe(decision["approved_by"])}; '
                  f'до {safe(decision["expires_at"])}. {safe(decision["reason"])}']
    if profile == 'fast':
        lines += ['**Trivy не запускался: зависимости не проверены. Нужен полный запуск на main/по расписанию.**', '']
    else:
        lines += dependency_markdown(describe_dependencies(reports['trivy'], manifest))
    if bytecode_state is not None and bytecode_state.get('status') in ('not_configured', 'not_applicable'):
        lines += ['**Java-байткод не проверен:** ' + bytecode_state['status'] + '.', '']
    return int(blocked), '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, default=Path('reports'))
    parser.add_argument('--mode', choices=('report', 'high', 'strict', 'reviewed'), default='report')
    parser.add_argument('--project', default=os.environ.get('CI_PROJECT_PATH'))
    parser.add_argument('--branch', default=os.environ.get('CI_MERGE_REQUEST_SOURCE_BRANCH_NAME') or os.environ.get('CI_COMMIT_REF_NAME'))
    parser.add_argument('--exceptions-file', type=Path,
                        default=repository_root() / 'config/security-exceptions.json')
    args = parser.parse_args()
    try:
        if args.exceptions_file.is_symlink() or args.exceptions_file.stat().st_size > 1024 * 1024:
            raise ValueError('invalid exceptions file')
        policy = json.loads(args.exceptions_file.read_text())
        code, text = evaluate(args.reports, args.mode, args.project, args.branch, policy)
    except (OSError, ValueError, TypeError, KeyError):
        code, text = 2, '# SecureCode — CI gate\n\n**НЕ ПРОВЕРЕНО: отсутствующие, неполные или некорректные результаты.**\n'
        (args.reports / 'gate-findings.json').unlink(missing_ok=True)
    args.reports.mkdir(parents=True, exist_ok=True)
    target = args.reports / 'gate.md'
    target.write_text(text)
    target.chmod(0o600)
    print('CI gate: ' + ('passed' if code == 0 else 'review required' if code == 1 else 'technical failure'))
    return code


if __name__ == '__main__':
    sys.exit(main())
