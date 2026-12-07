"""Produce review suggestions, never confirmed security verdicts."""
from securecode.rules.community_rules import load_catalog, guidance as rule_guidance
import argparse
import html
import json
from pathlib import Path

from securecode.reporting.validate_reports import validate
from securecode.scanning.sast_engine import public_identity
from securecode.scanning.language_profiles import coverage
from securecode.scanning.java_bytecode import load_findings
from securecode.scanning.dependency_coverage import describe as describe_dependencies, markdown as dependency_markdown

# Only local guidance is displayed; scanner-provided messages/snippets may contain secrets.
RULE_CATALOG = load_catalog()


def safe(value):
    # Scanner fields are untrusted Markdown. Do not embed snippets or secret values.
    value = html.escape(str(value), quote=True)
    for char in '\\`*_{}[]()#+!|~':
        value = value.replace(char, '\\' + char)
    return value.replace('\r', ' ').replace('\n', ' ')


def location(path, line=None):
    path = str(path)
    if path.startswith('/src/'):
        path = path[5:]
    return safe(path) + (f', строка {safe(line)}' if line else ', строка не указана сканером')


def overview(reports, manifest, technical_failure):
    rows = []
    counts = {}
    failed = technical_failure
    labels = {'semgrep': 'Код — SAST', 'trivy': 'Зависимости — SCA', 'gitleaks': 'Возможные секреты'}
    for name, label in labels.items():
        status = manifest.get('scanners', {}).get(name, {}).get('status')
        if name == 'trivy' and manifest.get('profile') == 'fast' and status == 'skipped_profile':
            rows.append(f'| {label} | Не запускалась: fast | Не определено |')
            continue
        try:
            data = json.loads((reports / f'{name}.json').read_text())
            count = validate(name, data)
            if status is not None and status != 'complete':
                raise ValueError('scanner did not complete')
            if name == 'semgrep' and manifest.get('languages'):
                coverage(data, manifest['languages'])
            counts[name] = count
            if name == 'trivy':
                info = describe_dependencies(data, manifest)
                state = {'no_package_evidence': 'Нет данных о пакетах', 'partial': 'Частичное покрытие',
                         'evidence_reported': 'Есть данные; полнота не установлена'}[info['status']]
                shown = 'Не определено' if info['status'] == 'no_package_evidence' else str(count)
                rows.append(f'| {label} | {state} | {shown} |')
            else:
                rows.append(f'| {label} | Выполнена | {count} |')
        except (OSError, ValueError, KeyError, TypeError):
            failed = True
            rows.append(f'| {label} | Ошибка / не проверено | Не определено |')
    state = manifest.get('scanners', {}).get('findsecbugs')
    if state is not None:
        if state.get('status') in ('not_configured', 'not_applicable'):
            rows.append(f"| Java-байткод | Не проверено: {safe(state['status'])} | Не определено |")
        else:
            try:
                counts['findsecbugs'] = len(load_findings(reports, state))
                rows.append(f"| Java-байткод | Выполнена | {counts['findsecbugs']} |")
            except (OSError, ValueError, KeyError, TypeError):
                failed = True
                rows.append('| Java-байткод | Ошибка / не проверено | Не определено |')
    lines = ['## Краткий результат', '',
             f"Профиль: {safe(manifest.get('profile', 'не указан'))}.", '',
             '| Область | Результат проверки | Сигналов для разбора |',
             '| --- | --- | --- |', *rows, '',
             'Числа обозначают сигналы инструментов, а не подтверждённые уязвимости. '
             'Они не дедуплицированы и не складываются в число уникальных проблем.', '']
    if failed:
        lines += ['**Проверка неполная.** Сначала устраните технические сбои и повторите анализ. '
                  'Полученные находки можно разбирать, но отсутствие других находок не является результатом полной проверки.', '']
    elif not any(counts.values()):
        lines += ['В выполненных проверках сигналы не обнаружены. Это не подтверждает безопасность приложения; '
                  'невыполненные проверки остаются непроверенными.', '']
    else:
        lines += ['Найдены места, требующие ручного разбора. Оцените реальное использование кода '
                  'и зависимостей до принятия решения об исправлении.', '']
    lines += ['## Что делать разработчику', '',
              '1. Убедитесь, что отчёт относится к нужному commit и все необходимые проверки выполнены.',
              '2. Сначала проверьте возможные действующие секреты и зависимости с оценками HIGH/CRITICAL. '
              'Это порядок разбора, а не подтверждение серьёзности проблемы в приложении.',
              '3. Для SAST-находок откройте указанное место и проверьте входные данные, назначение кода и существующие защиты.',
              '4. Зафиксируйте решение, обоснование, ответственного и срок. После исправления выполните повторный анализ.', '',
              'Исходная оценка каждой находки: **требует проверки**. Автоматическое подтверждение '
              'уязвимости и автоматическое исправление не выполняются.', '']
    return lines, failed


def render(reports, output, technical_failure=False):
    lines = ['# SecureCode — отчёт о проверке приложения', '',
             'Это предположения автоматических сканеров, а не подтверждённые ошибки. '
             'Для каждого пункта нужно проверить контекст и применимость вручную.', '',
             'Фрагменты исходного кода и значения возможных секретов в этот отчёт не включаются.', '']
    manifest = {}
    manifest_path = reports / 'run.json'
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        lines += [f"Запуск: {safe(manifest.get('run_id', 'не указан'))}.", '',
                  f"Источник: {safe(manifest.get('source', 'не указан'))}.", '',
                  f"Начало (UTC): {safe(manifest.get('started_at', 'не указано'))}.", '',
                  f"Снимок SHA-256: {safe(manifest.get('snapshot', {}).get('sha256', 'не указан'))}.", '',
                  f"Языки проверки: {safe(', '.join(manifest.get('languages', ['java'])))}.", '',
                  f"Git commit источника: {safe(manifest.get('git', {}).get('commit') or 'Git не определён')}. "
                  f"Изменения в рабочем дереве: {safe(manifest.get('git', {}).get('dirty'))}.", '',
                  'Подробный статус, версии и коды инструментов: run.json.', '']
        excluded = [name for name, count in manifest.get('snapshot', {}).get('language_files', {}).items()
                    if count and name not in manifest.get('languages', ['java'])]
        if excluded:
            lines += ['**Вне выбранного SAST-профиля:** ' + safe(', '.join(excluded)) + '. Эти языки не проверялись локальными правилами.', '']
        technical_failure |= manifest.get('status') != 'complete'
    engine=public_identity(manifest.get('sast_engine')) or {}
    if engine:
        lines += [f"SAST: {safe(engine['name'])} {safe(engine['version'])}, режим {safe(engine['mode'])}.", '']
        if 'java' in manifest.get('languages',[]):
            lines += ['Известные ограничения OpenGrep 2.0.0: четыре SQL-пропуска в контрольных примерах. '
                      'Это ограничение покрытия, а не находки в проверяемом приложении. См. документацию развития OpenGrep.', '']
    summary, failed = overview(reports, manifest, technical_failure)
    lines += summary
    for scanner, state in manifest.get('scanners',{}).items():
        if state.get('error_types'):
            lines += [f"Ошибка анализатора {safe('OpenGrep' if scanner=='semgrep' else scanner)}: " +
                      safe(', '.join(f'{kind}: {count}' for kind,count in state['error_types'].items())) + '. Покрытие неполное.', '']
    scope = manifest.get('sast_scope', {})
    if scope.get('configured'):
        lines += ['## Область SAST', '',
                  'Исключения относятся только к SAST. Trivy и Gitleaks получают полный снимок.', '',
                  'Include: ' + safe(', '.join(scope['include_paths'])) + '.', '',
                  f"Исключено файлов: {scope['excluded_files_total']}. SHA-256 конфигурации: {safe(scope['config_sha256'])}.", '',
                  '| Путь вне SAST | Причина |', '| --- | --- |']
        for row in scope['excluded_files'][:20]:
            lines.append(f"| {safe(row['path'])} | {safe(row['reason'])} |")
        if scope['excluded_files_total'] > 20:
            lines += ['', 'Показаны первые 20 путей. В run.json сохранены счётчики, хеш полного списка '
                      'и до 1000 исключённых путей.']
        lines += ['', 'Исключённые файлы не проверены SAST. Встроенные исключения SAST-движка могут дополнительно '
                  'уменьшать покрытие; фактическое число просмотренных файлов указано отдельно.', '']
    if technical_failure:
        lines += ['**Сканирование неполное:** один или несколько инструментов завершились с технической ошибкой. '
                  'Даже корректный JSON может содержать только часть результатов.', '']
    for name in ('semgrep', 'trivy', 'gitleaks'):
        lines += [f"## {('OpenGrep' if engine.get('name')=='opengrep' else name) if name=='semgrep' else name}", '']
        if name == 'trivy' and manifest.get('profile') == 'fast' and manifest.get('scanners', {}).get(name, {}).get('status') == 'skipped_profile':
            lines += ['**Не запускался:** быстрый профиль проверяет SAST и секреты. Зависимости не проверены; нужен полный запуск.', '']
            continue
        try:
            declared_status = manifest.get('scanners', {}).get(name, {}).get('status')
            if declared_status is not None and declared_status != 'complete':
                raise ValueError('scanner did not complete')
            data = json.loads((reports / f'{name}.json').read_text())
            count = validate(name, data)
            if name == 'semgrep' and manifest.get('languages'):
                coverage(data, manifest['languages'])
        except (OSError, ValueError, TypeError, KeyError):
            failed = True
            lines += ['**Не проверено:** отчёт отсутствует, повреждён или содержит ошибку сканера. '
                      'Повторите сканирование; вывод об отсутствии проблем сделать нельзя.', '']
            continue
        lines += [f'Предположений для проверки: {count}.', '']
        if not count:
            lines += ['Сканер не сообщил о потенциальных проблемах в пределах выполненной проверки. '
                      'Это не гарантирует их отсутствия.', '']
        if name == 'semgrep':
            lines += [f"Фактически просмотрено файлов: {len(data['paths']['scanned'])}.", '',
                      'Исключения проекта могут уменьшать покрытие; число просмотренных файлов не означает полный анализ.', '']
            for item in data['results']:
                lines += [f"### Возможная проблема: {safe(item['check_id'])}", '',
                          f"Место: {location(item['path'], item['start'].get('line'))}.", '',
                          'Проверьте этот участок: сработал шаблон локального правила. '
                          'Уточните назначение кода, входные данные и защитные меры; '
                          'совпадение само по себе не подтверждает уязвимость.', '']
                guidance = rule_guidance(item['check_id'], RULE_CATALOG)
                if guidance:
                    lines += [f"Проверка: {safe(guidance['title'])} ({safe(guidance['cwe'])}).", '',
                              safe(guidance['review']), '']
        elif name == 'trivy':
            lines += dependency_markdown(describe_dependencies(data, manifest))
            for result in data.get('Results', []):
                for item in result.get('Vulnerabilities') or []:
                    lines += [f"### Возможная уязвимость зависимости: {safe(item['VulnerabilityID'])}", '',
                              f"Место: {location(result['Target'])}.", '',
                              f"Пакет: {safe(item['PkgName'])}; обнаруженная версия: "
                              f"{safe(item.get('InstalledVersion', 'не указана'))}. "
                              f"Оценка сканера: {safe(item['Severity'])}.", '',
                              'Проверьте фактическую версию, наличие зависимости в поставке и '
                              'применимость условий уязвимости. Сопоставление с базой CVE '
                              'не подтверждает возможность эксплуатации в этом проекте.', '',
                              f"Версия исправления по данным сканера: {safe(item.get('FixedVersion') or 'не указана')}. "
                              'Перед обновлением проверьте совместимость.', '']
        else:
            for item in data:
                lines += [f"### Возможный секрет: {safe(item['RuleID'])}", '',
                          f"Место: {location(item['File'], item['StartLine'])}.", '',
                          'Проверьте это место в локальном редакторе: строка похожа на секрет, '
                          'но может быть тестовой заглушкой. Значение скрыто. '
                          'Если секрет действующий, отзовите или замените его и проверьте историю Git. '
                          'Не копируйте значение в задачи и общедоступные отчёты.', '']
    state = manifest.get('scanners', {}).get('findsecbugs')
    if state is not None:
        lines += ['## SpotBugs + FindSecBugs — Java-байткод', '']
        if state.get('status') in ('not_configured', 'not_applicable'):
            lines += ['**Не проверено:** артефакты Java-сборки не переданы либо Java вне выбранного профиля.', '']
        else:
            try:
                bytecode_rows = load_findings(reports, state)
                lines += [f"Классов проанализировано: {state['artifacts']['class_count']}. "
                          f'Предположений для проверки: {len(bytecode_rows)}.', '',
                          'Путь взят из метаданных байткода и может требовать поиска в исходниках модуля. '
                          'Совпадения с исходным SAST автоматически не объединяются.', '']
                for row in bytecode_rows:
                    lines += [f"### Возможная проблема: {safe(row['rule_id'])}", '',
                        f"Место: {location(row.get('path') or row.get('class') or 'не указано', row.get('line'))}.", '',
                        f"Метод: {safe(row.get('method') or 'не указан')}. Приоритет инструмента: {row['priority']}.", '',
                        'Проверьте этот участок: проследите входные данные и существующие защиты. '
                        'Сигнал анализа байткода требует ручного подтверждения.', '']
            except (OSError, ValueError, KeyError, TypeError):
                failed = True
                lines += ['**Не проверено:** анализ байткода не завершён или доказательства некорректны.', '']
    lines += ['## Нормативная трассировка', '',
              'Связи технических процедур с кандидатами нормативных оснований и хеши доказательств '
              'формируются в сопутствующем [отчёте по контролям РК](controls-kz.md). '
              'Если файл отсутствует или содержит ошибку, нормативная часть не проверена.', '',
              'Матрица остаётся черновиком: редакции, пункты и применимость требуют подтверждения специалистом. '
              'Сигнал сканера не является доказанным нарушением нормативного требования.', '',
              '## Границы проверки', '',
              'Проверяются поддерживаемые локальными правилами конструкции и доступные сканеру сведения '
              'о зависимостях и возможных секретах. Исключения и ограничения инструментов уменьшают покрытие. '
              'Проверка работающего приложения, бизнес-логики, прав доступа и промышленной конфигурации '
              'этим отчётом не подтверждается.', '',
              'Проверка политики CI хранится в gate.md, параметры и версии — в run.json. '
              'Зелёный pipeline в режиме report допускает наличие находок и не означает безопасность приложения.', '',
              '## Результат ручной проверки', '',
              'Для каждого пункта зафиксируйте: подтверждено / ложное срабатывание / '
              'нужны дополнительные данные; обоснование и принятое действие.', '',
              'Отчёт не подтверждает юридическое соответствие требованиям ИБ.', '']
    output.write_text('\n'.join(lines))
    output.chmod(0o600)
    return int(failed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, default=Path('/reports'))
    parser.add_argument('--output', type=Path, default=Path('/reports/review.md'))
    parser.add_argument('--technical-failure', action='store_true')
    args = parser.parse_args()
    raise SystemExit(render(args.reports, args.output, args.technical_failure))


if __name__ == '__main__':
    main()
