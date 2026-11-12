"""Produce review suggestions, never confirmed security verdicts."""
import argparse
import html
import json
from pathlib import Path

from validate_reports import validate
from language_profiles import coverage

# Only local guidance is displayed; scanner-provided messages/snippets may contain secrets.
RULE_CATALOG = json.loads((Path(__file__).resolve().parents[1] / 'rules/catalog.json').read_text())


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


def render(reports, output, technical_failure=False):
    lines = ['# SecureCode — места для проверки', '',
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
    failed = technical_failure
    if technical_failure:
        lines += ['**Сканирование неполное:** один или несколько инструментов завершились с технической ошибкой. '
                  'Даже корректный JSON может содержать только часть результатов.', '']
    for name in ('semgrep', 'trivy', 'gitleaks'):
        lines += [f'## {name}', '']
        if name == 'trivy' and manifest.get('profile') == 'fast' and manifest.get('scanners', {}).get(name, {}).get('status') == 'skipped_profile':
            lines += ['**Не запускался:** быстрый профиль проверяет SAST и секреты. Зависимости не проверены; нужен полный запуск.', '']
            continue
        try:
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
                guidance = RULE_CATALOG['rules'].get(item['check_id'].split('.')[-1])
                if guidance:
                    lines += [f"Проверка: {safe(guidance['title'])} ({safe(guidance['cwe'])}).", '',
                              safe(guidance['review']), '']
        elif name == 'trivy':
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
    lines += ['## Результат ручной проверки', '',
              'Для каждого пункта зафиксируйте: подтверждено / ложное срабатывание / '
              'нужны дополнительные данные; обоснование и принятое действие.', '',
              'Отчёт не подтверждает юридическое соответствие требованиям ИБ.', '']
    output.write_text('\n'.join(lines))
    output.chmod(0o600)
    return int(failed)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, default=Path('/reports'))
    parser.add_argument('--output', type=Path, default=Path('/reports/review.md'))
    parser.add_argument('--technical-failure', action='store_true')
    args = parser.parse_args()
    raise SystemExit(render(args.reports, args.output, args.technical_failure))
