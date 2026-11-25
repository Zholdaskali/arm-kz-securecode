"""Локальное opt-in сравнение на собственном compile-only fixture; не оценка prod-готовности.
Подготовка закреплённых инструментов: docs/archive/java-analyzer-comparison.md.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests/fixtures/java-analyzer-comparison'
JDK = 'eclipse-temurin:21-jdk@sha256:0a3f329821dcadf54b2a3033a15e2e9f007069a9db43d7f51897e6b80e726b07'
HASHES = {
    'findsecbugs-cli-1.14.0.zip': 'ff546e16e596ade5b6534a6da87881e569429bf46dfd8faed63ca63cdd69b4f8',
    'javax.servlet-api-4.0.1.jar': '83a03dd877d3674576f0da7b90755c8524af099ccf0607fc61aa971535ad7c60',
    'jakarta.servlet-api-6.0.0.jar': 'c034eb1afb158987dbb53a5fea0cadf611c8dae8daadd59c44d9d5ab70129cef',
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(expected, hits):
    if not isinstance(expected, dict) or not expected or any(
            not isinstance(m, str) or not m or type(value) is not bool for m, value in expected.items()):
        raise ValueError('Недопустимая эталонная разметка')
    if not hits <= expected.keys():
        raise ValueError('Неизвестный метод в результате')
    return {key: sorted(m for m, positive in expected.items() if
        (positive, m in hits) == state) for key, state in
        {'tp': (True, True), 'fn': (True, False), 'fp': (False, True), 'tn': (False, False)}.items()}


def run(cache, output):
    os.umask(0o077)
    for filename, wanted in HASHES.items():
        path = cache / filename
        if path.is_symlink() or digest(path) != wanted:
            raise ValueError('Неверная контрольная сумма инструмента')
    if output.exists() or output.is_symlink():
        raise ValueError('Нужен новый каталог результатов')
    output.mkdir(parents=True, mode=0o700)
    output = output.resolve()
    tools = output / 'tools'
    with zipfile.ZipFile(cache / 'findsecbugs-cli-1.14.0.zip') as archive:
        for entry in archive.infolist():
            path = Path(entry.filename)
            if path.is_absolute() or '..' in path.parts or (entry.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('Недопустимый путь архива')
        archive.extractall(tools)
    classes = output / 'classes'
    classes.mkdir()
    artifacts = output / 'raw'
    artifacts.mkdir()
    common = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--memory', '1g', '--cpus', '2', '--pids-limit', '256',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m', '--user', f'{os.getuid()}:{os.getgid()}',
        '-v', f'{FIXTURE / "src"}:/src:ro', '-v', f'{cache.resolve()}:/deps:ro',
        '-v', f'{tools}:/tools:ro', '-v', f'{artifacts}:/out']
    timings = {}

    def execute(name, command, env=None):
        started = time.monotonic()
        result = subprocess.run(command, capture_output=True, timeout=180, env=env, cwd=ROOT)
        (output / (name + '.log')).write_bytes(result.stdout + result.stderr)
        timings[name] = round(time.monotonic() - started, 3)
        if result.returncode:
            raise RuntimeError(f'{name}: техническая ошибка, код {result.returncode}; см. приватный лог')

    classpath = '/deps/javax.servlet-api-4.0.1.jar:/deps/jakarta.servlet-api-6.0.0.jar'
    source_files = sorted((FIXTURE / 'src').rglob('*.java'))
    execute('compile', common + ['-v', f'{classes}:/classes', '--entrypoint', 'javac', JDK,
        '-proc:none', '--release', '11', '-cp', classpath, '-d', '/classes',
        *['/src/' + p.relative_to(FIXTURE / 'src').as_posix() for p in source_files]])
    base = ['-textui', '-effort:max', '-low', '-xml:withMessages', '-auxclasspath', classpath,
            '-onlyAnalyze', 'com.securecode.evaluation.*']
    core_cp = ':'.join('/tools/lib/' + p.name for p in sorted((tools / 'lib').glob('*.jar'))
                       if not p.name.startswith('findsecbugs-plugin-'))
    java = common + ['-v', f'{classes}:/classes:ro', '--entrypoint', 'java', JDK, '-Xmx512m', '-cp']
    execute('spotbugs', java + [core_cp, 'edu.umd.cs.findbugs.LaunchAppropriateUI', *base,
        '-output', '/out/spotbugs.xml', '/classes'])
    execute('findsecbugs', java + ['/tools/lib/*', 'edu.umd.cs.findbugs.LaunchAppropriateUI', *base,
        '-pluginList', '/tools/lib/findsecbugs-plugin-1.14.0.jar', '-include', '/tools/include.xml',
        '-output', '/out/findsecbugs.xml', '/classes'])
    expected = json.loads((FIXTURE / 'expected.json').read_text())['methods']
    results = {}
    for name in ('spotbugs', 'findsecbugs'):
        xml = ET.parse(artifacts / (name + '.xml')).getroot()
        errors = xml.find('Errors')
        if errors is None or errors.get('errors') != '0' or errors.get('missingClasses') != '0':
            raise ValueError('Анализ bytecode неполный; показатели качества не подтверждены')
        warnings = []
        for bug in xml.findall('BugInstance'):
            method = bug.find('Method')
            if method is not None and bug.get('type', '').startswith('SQL_'):
                warnings.append(dict(method=method.get('classname') + '.' + method.get('name'), type=bug.get('type')))
        results[name] = dict(measure(expected, {w['method'] for w in warnings}), warnings=warnings,
            seconds=timings[name], report_sha256=digest(artifacts / (name + '.xml')))
    semgrep = output / 'semgrep'
    semgrep.mkdir()
    env = dict(os.environ, SOURCE_DIR=str(FIXTURE / 'src'), REPORTS_DIR=str(semgrep),
               LOCAL_UID=str(os.getuid()), LOCAL_GID=str(os.getgid()))
    execute('semgrep', ['docker', 'compose', 'run', '--rm', '-T', '--no-deps', 'semgrep',
        'scan', '--jobs', '2', '--config', '/rules/community/java', '--metrics=off',
        '--disable-version-check', '--strict', '--json', '--output', '/reports/semgrep.json', '/src'], env)
    raw = json.loads((semgrep / 'semgrep.json').read_text())
    scanned = {Path(p).name for p in raw['paths']['scanned']}
    if raw['errors'] or not {p.name for p in source_files} <= scanned:
        raise ValueError('Semgrep: неполное покрытие fixture')
    hits = set()
    for item in raw['results']:
        if 'CWE-89' not in str(item.get('extra', {}).get('metadata', {}).get('cwe', '')):
            continue
        path = FIXTURE / 'src' / Path(item['path']).relative_to('/src')
        methods = [(i + 1, match.group(1)) for i, line in enumerate(path.read_text().splitlines())
                   if (match := re.search(r'public void (\w+)\(', line))]
        method = next(m for line, m in reversed(methods) if line <= item['start']['line'])
        hits.add('com.securecode.evaluation.' + path.stem + '.' + method)
    results['semgrep_current'] = dict(measure(expected, hits), seconds=timings['semgrep'],
                                    report_sha256=digest(semgrep / 'semgrep.json'))
    report = dict(scope='14 method-level local SQL cases; compile only; no general readiness verdict',
        generated_at=datetime.now(timezone.utc).isoformat(), jdk_image=JDK, dependencies=HASHES,
        spotbugs_version='4.9.3', findsecbugs_version='1.14.0',
        compilation_seconds=timings['compile'], rules_sha256=digest(ROOT / 'config/community-rules.lock.json'),
        fixture_sha256={p.relative_to(FIXTURE).as_posix(): digest(p) for p in sorted(FIXTURE.rglob('*')) if p.is_file()},
        results=results)
    (output / 'assessment.json').write_text(json.dumps(report, indent=2) + '\n')
    for name, result in results.items():
        print(name, {key: len(result[key]) for key in ('tp', 'fn', 'fp', 'tn')})
    print('Протокол:', output / 'assessment.json')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=ROOT / 'reports/tool-cache')
    parser.add_argument('--output', type=Path, default=ROOT / 'reports/java-analyzer-comparison' / uuid.uuid4().hex)
    args = parser.parse_args()
    try:
        run(args.cache, args.output)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, 'Сравнение не завершено: ' + str(error) + '\n')
