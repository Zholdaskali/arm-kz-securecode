"""CI policy over validated scanner results. Never displays finding contents."""
import argparse
import json
from pathlib import Path
import sys

from validate_reports import validate
from language_profiles import coverage


def evaluate(folder, mode):
    if mode not in ('report', 'high', 'strict'):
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
    semgrep_high = 0
    for item in reports['semgrep']['results']:
        severity = item.get('extra', {}).get('severity')
        if severity not in ('INFO', 'WARNING', 'ERROR'):
            raise ValueError('invalid Semgrep severity')
        semgrep_high += severity == 'ERROR'
    trivy_high = 0
    for result in reports.get('trivy', {}).get('Results', []):
        for item in result.get('Vulnerabilities') or []:
            severity = item['Severity']
            if severity not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                raise ValueError('invalid Trivy severity')
            trivy_high += severity in ('HIGH', 'CRITICAL')
    candidates = semgrep_high + trivy_high + counts['gitleaks']
    blocked = mode == 'high' and candidates > 0 or mode == 'strict' and sum(counts.values()) > 0
    lines = ['# SecureCode — CI gate', '', f'Политика: {mode}. Профиль: {profile}.', '',
             '| Сканер | Предположений для ручной проверки |', '| --- | --- |',
             *[f'| {name} | {count} |' for name, count in counts.items()], '',
             f'Кандидатов по порогу high: {candidates}.', '',
             '**Порог политики превышен — требуется разбор находок.**' if blocked else '**Проверка политики пройдена.**', '',
             'Срабатывания не подтверждают уязвимость автоматически. '
             'report не блокирует находки; high блокирует Semgrep ERROR, Trivy HIGH/CRITICAL и любой секрет; '
             'strict блокирует любые находки, включая информационные.', '']
    if profile == 'fast':
        lines += ['**Trivy не запускался: зависимости не проверены. Нужен полный запуск на main/по расписанию.**', '']
    return int(blocked), '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, default=Path('reports'))
    parser.add_argument('--mode', choices=('report', 'high', 'strict'), default='report')
    args = parser.parse_args()
    try:
        code, text = evaluate(args.reports, args.mode)
    except (OSError, ValueError, TypeError, KeyError):
        code, text = 2, '# SecureCode — CI gate\n\n**НЕ ПРОВЕРЕНО: отсутствующие, неполные или некорректные результаты.**\n'
    args.reports.mkdir(parents=True, exist_ok=True)
    target = args.reports / 'gate.md'
    target.write_text(text)
    target.chmod(0o600)
    print('CI gate: ' + ('passed' if code == 0 else 'review required' if code == 1 else 'technical failure'))
    return code


if __name__ == '__main__':
    sys.exit(main())
