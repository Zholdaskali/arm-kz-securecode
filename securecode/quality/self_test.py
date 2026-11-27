"""Live scanner contract tests. Never executes or builds the fixture code."""
from securecode.shared.paths import repository_root
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
import json
import os
import subprocess
import sys
from pathlib import Path

from securecode.reporting.render_report import render
from securecode.reporting.validate_reports import validate

ROOT = repository_root()
SCANNERS = ('semgrep', 'trivy', 'gitleaks')


def assess(name, data, positive):
    count = validate(name, data)
    if not positive:
        return count == 0, f'Ожидалось 0 находок, получено {count}'
    if name == 'semgrep':
        found = any(x['check_id'].split('.')[-1] == 'use-of-md5'
                    and x['path'].endswith('/LegacyDigest.java')
                    and x['start'].get('line') == 10 for x in data['results'])
        return found, 'Ловушка MD5: LegacyDigest.java:10'
    if name == 'trivy':
        found = any(v.get('VulnerabilityID') == 'CVE-2021-44228'
                    and v.get('PkgName') == 'org.apache.logging.log4j:log4j-core'
                    and v.get('InstalledVersion') == '2.14.1'
                    for r in data.get('Results', [])
                    for v in r.get('Vulnerabilities') or [])
        return found, 'Ловушка CVE-2021-44228: log4j-core 2.14.1 в pom.xml'
    found = any(x['RuleID'] == 'github-pat' and x['File'].endswith('/application.properties')
                and x['StartLine'] == 3 for x in data)
    return found, 'Ловушка искусственного GitHub PAT: config/application.properties:3 (значение скрыто)'


def run():
    os.chdir(ROOT)
    os.umask(0o077)
    reports = ROOT / 'reports' / 'self-test'
    reports.mkdir(parents=True, exist_ok=True)
    reports.chmod(0o700)
    lock = reports / '.lock'
    try:
        lock.mkdir()
    except FileExistsError:
        print('Self-test уже запущен; проверьте reports/self-test/.lock', file=sys.stderr)
        return 2
    try:
        env = dict(os.environ, LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()))
        cache = subprocess.run(['docker', 'compose', 'run', '--rm', '-T', '--no-deps', 'trivy-cache-init'],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        if cache.returncode:
            (reports / 'summary.md').write_text('# Self-test\n\nТЕХНИЧЕСКИЙ СБОЙ: подготовка кеша Trivy.\n')
            return 2
        code = run_locked(reports)
        if code == 2:
            return code
        from securecode.quality.test_rules import run_all
        rules_code = run_all()
        with (reports / 'summary.md').open('a') as summary:
            status = 'ПРОЙДЕНА' if rules_code == 0 else 'НЕ ПРОЙДЕНА — проверьте пропуски или технические сбои'
            summary.write('\n## Расширенная проверка языковых правил\n\n'
                          + status + '. [Результаты по всем языкам](../rules-coverage.md).\n')
        return max(code, rules_code)
    finally:
        lock.rmdir()


def run_locked(reports):
    mode = os.environ.get('SCAN_MODE', 'parallel')
    if mode not in ('parallel', 'sequential'):
        print('SCAN_MODE должен быть parallel или sequential', file=sys.stderr)
        return 2
    started = monotonic()
    summary = reports / 'summary.md'
    summary.unlink(missing_ok=True)
    rows = []
    failed = False
    for case in ('production-like', 'clean'):
        folder = reports / case
        folder.mkdir(exist_ok=True)
        folder.chmod(0o700)
        env = dict(os.environ, SOURCE_DIR=str(ROOT / 'tests' / 'fixtures' / case),
                   REPORTS_DIR=str(folder), LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()))
        def scan_one(name):
            target = folder / f'{name}.json'
            target.unlink(missing_ok=True)
            print(f'{case}: запуск {name}…', flush=True)
            try:
                result = subprocess.run(['docker', 'compose', 'run', '--rm', '-T', '--no-deps', name],
                                        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        timeout=600)
                if result.returncode not in ((0, 10) if name == 'gitleaks' else (0,)):
                    raise RuntimeError(f'код сканера {result.returncode}')
                data = json.loads(target.read_text())
                ok, detail = assess(name, data, case == 'production-like')
                if name == 'gitleaks' and ((result.returncode == 10) != bool(data)):
                    raise RuntimeError('код Gitleaks не соответствует наличию находок')
                status = 'ПРОЙДЕН' if ok else ('ПРОПУСК ЛОВУШКИ' if case == 'production-like' else 'НЕОЖИДАННАЯ НАХОДКА')
            except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.TimeoutExpired):
                ok, status = False, 'ТЕХНИЧЕСКИЙ СБОЙ'
                detail = 'Нет достоверного результата; проверьте Docker, сеть/базу Trivy и JSON отчёт.'
            print(f'{case} / {name}: {status}', flush=True)
            if target.exists():
                try:
                    target.chmod(0o600)
                except PermissionError:
                    pass  # Root-owned Trivy file on Linux; private parent directory.
            return ok, f'| {case} | {name} | {status} | {detail} |'

        # Сценарии идут последовательно: одновременно работает только один Trivy
        # с общим кешем. Внутри сценария независимые сканеры работают параллельно.
        workers = 3 if mode == 'parallel' else 1
        with ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(scan_one, SCANNERS))
        for ok, row in results:
            failed |= not ok
            rows.append(row)
        render(folder, folder / 'review.md', technical_failure=any(
            f'| {case} |' in row and 'ТЕХНИЧЕСКИЙ СБОЙ' in row for row in rows))
    elapsed = monotonic() - started
    text = ['# Проверка ловушек SecureCode', '',
            f'Режим: {mode}. Время: {elapsed:.1f} с.', '',
            'Искусственные тестовые сценарии, имитирующие ошибки в рабочем проекте. '
            'Токен нерабочий; код и зависимость не собираются и не исполняются.', '',
            'Ловушки проверяют обнаружение конкретных сигналов, а не подтверждают '
            'эксплуатируемость или полное покрытие безопасности.', '',
            '| Сценарий | Сканер | Результат | Ожидание / пояснение |',
            '| --- | --- | --- | --- |', *rows, '',
            '**Есть пропуски или сбои — требуется проверка.**' if failed else '**Все 6 проверок пройдены.**', '',
            'Детальные предположения: [ловушки](production-like/review.md), [чистый пример](clean/review.md).', '',
            'Технический сбой не считается доказанным пропуском сканера. '
            'Отсутствие находок в чистом примере не гарантирует отсутствие других проблем.', '']
    summary.write_text('\n'.join(text))
    summary.chmod(0o600)
    print(f'Время самопроверки: {elapsed:.1f} с ({mode})')
    print('Отчёт: reports/self-test/summary.md')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(run())
