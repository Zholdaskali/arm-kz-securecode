"""Run every local Java rule on annotated positive/negative examples."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic

from render_report import safe
from validate_reports import validate
from language_profiles import PROFILES, semgrep_arguments

ROOT = Path(__file__).resolve().parents[1]


def expectations(source, rule_ids, extensions=('.java',)):
    positive, negative = set(), set()
    for path in sorted(p for p in source.iterdir() if p.suffix in extensions):
        for line, text in enumerate(path.read_text().splitlines(), 1):
            match = re.search(r'(?:#|//)\s*(ruleid|ok):\s*([\w-]+)\s*$', text)
            if match:
                kind, rule = match.groups()
                if rule not in rule_ids:
                    raise ValueError('Unknown rule in test annotations')
                (positive if kind == 'ruleid' else negative).add((rule, path.name, line + 1))
    if {x[0] for x in positive} != rule_ids or {x[0] for x in negative} != rule_ids:
        raise ValueError('Every rule needs positive and negative examples')
    if positive & negative:
        raise ValueError('Conflicting annotations')
    return positive, negative


def compare(data, positive, negative):
    validate('semgrep', data)
    actual = set()
    for item in data['results']:
        actual.add((item['check_id'].split('.')[-1], Path(item['path']).name, item['start']['line']))
    missed = positive - actual
    false_positives = actual & negative
    unexpected = actual - positive - negative
    return missed, false_positives, unexpected


def run(language='java', java_profile='standard'):
    os.chdir(ROOT)
    os.umask(0o077)
    folder = ROOT / 'reports' / (language + ('-priority' if java_profile == 'priority' else '-rules'))
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    lock = folder / '.lock'
    try:
        lock.mkdir()
    except FileExistsError:
        print('Проверка правил уже запущена: reports/java-rules/.lock', file=sys.stderr)
        return 2
    try:
        return run_locked(folder, language, java_profile)
    finally:
        lock.rmdir()


def run_locked(folder, language='java', java_profile='standard'):
    started = monotonic()
    output = folder / 'coverage.md'
    output.unlink(missing_ok=True)
    target = folder / 'semgrep.json'
    target.unlink(missing_ok=True)
    try:
        catalog = json.loads((ROOT / 'rules/catalog.json').read_text())
        if java_profile not in ('standard', 'priority') or java_profile == 'priority' and language != 'java':
            raise ValueError('invalid priority language')
        rule_ids = {id for id, item in catalog['rules'].items() if item.get('language', 'java') == language
                    and item.get('profile', 'standard') == java_profile}
        config_file = 'java-priority.yaml' if java_profile == 'priority' else PROFILES[language]['rules']
        configured = set(re.findall(r'^\s*- id: "([\w-]+)"', (ROOT / 'rules' / config_file).read_text(), re.M))
        if configured != rule_ids:
            raise ValueError('Catalog differs from configured rules')
        source = ROOT / 'tests' / (language + ('-priority' if java_profile == 'priority' else '-rules'))
        positive, negative = expectations(source, rule_ids, PROFILES[language]['extensions'])
        env = dict(os.environ, SOURCE_DIR=str(source), REPORTS_DIR=str(folder),
                   LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()))
        print(f'Проверка {len(rule_ids)} {language}-правил: {len(positive)} ловушек и {len(negative)} отрицательных примеров…', flush=True)
        result = subprocess.run(['docker', 'compose', 'run', '--rm', '-T', '--no-deps', 'semgrep', *semgrep_arguments([language], java_profile)],
                                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
        if result.returncode:
            raise RuntimeError('Scanner failed')
        data = json.loads(target.read_text())
        missed, false_positives, unexpected = compare(data, positive, negative)
        lines = [f'# Проверка правил {language}', '', f"Версия набора: {catalog['version']}. Правил: {len(rule_ids)}.", '',
                 'Это проверка известных синтетических примеров; она не измеряет полноту анализа реальных проектов.', '',
                 '| Правило | Ловушки | Отрицательные примеры |', '| --- | --- | --- |']
        for rule in sorted(rule_ids):
            pos = [x for x in positive if x[0] == rule]
            neg = [x for x in negative if x[0] == rule]
            pos_status = 'ПРОПУСК' if any(x in missed for x in pos) else 'НАЙДЕНО'
            neg_status = 'ЛОЖНОЕ СРАБАТЫВАНИЕ' if any(x in false_positives for x in neg) else 'НЕ СРАБОТАЛО'
            lines.append(f'| {safe(rule)} | {pos_status} ({len(pos)}) | {neg_status} ({len(neg)}) |')
        for title, items in [('Пропущенные ловушки', missed), ('Ложные срабатывания', false_positives),
                             ('Неожиданные находки вне аннотаций', unexpected)]:
            lines += ['', f'## {title}: {len(items)}', '']
            lines += [f'- {safe(rule)}: {safe(path)}, строка {line}' for rule, path, line in sorted(items)]
        failed = bool(missed or false_positives or unexpected)
        lines += ['', '**Требуется проверка правил.**' if failed else '**Все тестовые примеры пройдены.**', '',
                  f'Время: {monotonic() - started:.1f} с.', '']
        code = int(failed)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired):
        lines = [f'# Проверка правил {language}', '', '**ТЕХНИЧЕСКИЙ СБОЙ — покрытие не подтверждено.**', '',
                 'Проверьте доступ к Docker, корректность конфигурации, каталога и JSON Semgrep. '
                 'Отсутствующий результат не считается успешным тестом.', '']
        code = 2
    output.write_text('\n'.join(lines))
    output.chmod(0o600)
    if target.exists():
        target.chmod(0o600)
    print(f'Отчёт: {output.relative_to(ROOT) if output.is_relative_to(ROOT) else output}')
    print('Тесты пройдены' if code == 0 else 'Есть пропуски/ложные срабатывания' if code == 1 else 'Технический сбой')
    return code


if __name__ == '__main__':
    raise SystemExit(run())
