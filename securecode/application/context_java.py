"""Optional AST-based Java context analysis on a separately verified source snapshot."""
from securecode.shared.paths import repository_root
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from securecode.scanning.source_snapshot import snapshot
from securecode.reporting.render_report import safe

ROOT = repository_root()


def run(source, reports):
    manifest = json.loads((reports / 'run.json').read_text())
    result = {'status': 'technical_error', 'findings': []}
    code = 2
    try:
        with tempfile.TemporaryDirectory(prefix='context-java-', dir=reports) as temp:
            frozen = Path(temp) / 'source'
            copied = snapshot(source.resolve(strict=True), frozen, reports.resolve())
            if copied['sha256'] != manifest.get('snapshot', {}).get('sha256'):
                raise ValueError('snapshot_mismatch')
            analyzer = ROOT / 'analyzers/java/JavaContext.java'
            process = subprocess.run(['java', '-Xmx512m', str(analyzer), str(frozen)],
                capture_output=True, timeout=120)
            result = json.loads(process.stdout)
            if not isinstance(result, dict) or not isinstance(result.get('findings'), list):
                raise ValueError('invalid_context_report')
            code = 0 if process.returncode == 0 and result.get('status') in ('complete', 'not_applicable') else 2
            result.update(source_commit=manifest.get('git', {}).get('commit'),
                snapshot_sha256=copied['sha256'], analyzer_sha256=hashlib.sha256(analyzer.read_bytes()).hexdigest(),
                runtime='JDK 21+ compiler AST, parse only', scope='one-hop declared-type Java/Spring guard-to-repository analysis')
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        result = dict(status='technical_error', reason=type(error).__name__, findings=[])
    path = reports / 'context-java.json'
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    path.chmod(0o600)
    lines = ['# Контекстный анализ Java', '', 'Статус: ' + safe(result.get('status')) + '.', '',
             'Эта проверка автоматически связывает guard контроллера, вызов метода сервиса '
             'и загрузку другого объекта по ID. Сигналы требуют проверки; это не доказательство эксплуатации.', '',
             'Не анализируются произвольные SpEL, все ветви проверок, наследование, реализации интерфейсов, '
             'wildcard imports, alias-переменные и цепочки глубже одного сервисного вызова. '
             'Неразрешённая связь не означает отсутствие проблемы.', '',
             f"Разобрано Java-файлов: {safe(result.get('java_files', 'не определено'))}. "
             f"Ошибок разбора: {safe(result.get('parse_errors', 'не определено'))}. "
             f"Неразрешённых кандидатов: {safe(result.get('unresolved_calls', 'не определено'))}.", '']
    lines += [f"Методов с PreAuthorize: {safe(result.get('annotated_method_guards', 'не определено'))}; "
              f"распознанных guard-методов с PathVariable: {safe(result.get('recognized_guard_methods', 'не определено'))}. "
              'Это показатели выбранной формы проверки, а не полнота оценки авторизации.', '']
    for f in result.get('findings', []):
        lines += ['## Возможная несогласованность доступа к объектам', '',
                  'Проверенный параметр: ' + safe(f['checked_parameter']) + '; загружаемый: ' + safe(f['loaded_parameter']) + '.', '',
                  safe(f['caller']) + ' → ' + safe(f['callee']) + '.', '']
        for key in ('guard', 'call', 'lookup'):
            lines += [f"{key}: {safe(f[key]['file'])}, строка {safe(f[key]['line'])}.", '']
        lines += ['Проверьте принадлежность загружаемого объекта проверенному родителю и право '
                  'пользователя на фактический объект. Закрепите отказ тестом на два разных объекта/пользователя.', '']
    if code:
        lines += ['**Проверка неполная или ошибочная. Отсутствие сигналов не является результатом успешного анализа.**', '']
    else:
        lines += ['Отсутствие других сигналов не подтверждает корректность авторизации приложения.', '']
    path = reports / 'context-java.md'
    path.write_text('\n'.join(lines))
    path.chmod(0o600)
    return code


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--reports', type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(run(args.source, args.reports))
