"""Assert only planted fixtures; unrelated upstream findings are not false positives."""
import argparse
import json
from pathlib import Path


def assess(reports, expected, profile):
    raw = json.loads((reports / 'semgrep.json').read_text())
    findings = raw['results']
    rows = []
    checks = expected.get('semgrep_checks')
    if checks is None:
        checks = [{'name': rule, 'rule_ids': [rule]} for rule in expected['semgrep_rules']]
    for check in checks:
        found = any(any(x['check_id'] == rule or x['check_id'].endswith('.' + rule)
                        for rule in check['rule_ids']) and
                    x['path'].endswith('/securecode_lab_cases/positive.py') for x in findings)
        rows.append((check['name'], 'PASS' if found else 'MISSED'))
    safe = [x for x in findings if x['path'].endswith('/securecode_lab_cases/negative.py')]
    rows.append(('safe examples', 'FALSE_POSITIVE' if safe else 'PASS'))
    secrets = json.loads((reports / 'gitleaks.json').read_text())
    found = any(x['RuleID'] == 'github-pat' and
                x['File'].endswith('/securecode_lab_cases/application.properties') for x in secrets)
    rows.append(('synthetic github-pat', 'PASS' if found else 'MISSED'))
    if profile == 'full':
        trivy = json.loads((reports / 'trivy.json').read_text())
        found = any(v.get('VulnerabilityID') == 'CVE-2021-44228' and
                    v.get('PkgName') == 'org.apache.logging.log4j:log4j-core' and
                    v.get('InstalledVersion') == '2.14.1'
                    for r in trivy.get('Results', [])
                    if r.get('Target', '').endswith('securecode_lab_cases/pom.xml')
                    for v in r.get('Vulnerabilities') or [])
        rows.append(('CVE-2021-44228', 'PASS' if found else 'MISSED'))
    else:
        rows.append(('CVE-2021-44228', 'NOT_CHECKED_FAST'))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, required=True)
    parser.add_argument('--expected', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', choices=['fast', 'full'], required=True)
    args = parser.parse_args()
    try:
        rows = assess(args.reports, json.loads(args.expected.read_text()), args.profile)
        failed = any(status in ('MISSED', 'FALSE_POSITIVE') for _, status in rows)
        text = ['# Проверка ловушек', '',
                '| Проверка | Результат |', '| --- | --- |']
        text += [f'| {name} | {status} |' for name, status in rows]
        text += ['', 'Пропуски и ложные срабатывания требуют проверки. '
                 'Находки в исходном Django оцениваются отдельно; это не подтверждённые уязвимости.', '']
        args.output.write_text('\n'.join(text))
        return int(failed)
    except (OSError, ValueError, KeyError, TypeError):
        args.output.write_text('# Проверка ловушек\n\nTECHNICAL_ERROR: доказательства неполны.\n')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
