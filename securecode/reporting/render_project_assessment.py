"""Separate scanner execution from evidence-based review of application quality."""
import argparse
import json
from pathlib import Path

from securecode.reporting.render_report import safe

AREAS = {
    'access_control': 'Авторизация и доступ к объектам',
    'business_logic': 'Бизнес-правила и переходы состояний',
    'data_integrity': 'Транзакции и конкурентные изменения',
    'session_security': 'Сессии и восстановление доступа',
    'file_handling': 'Хранение и скачивание файлов',
    'testing': 'Тесты критических сценариев',
    'operations': 'Рабочая инфраструктура и эксплуатация',
    'legal': 'Применимость нормативных требований',
}


def generate(reports, review=None):
    manifest = json.loads((reports / 'run.json').read_text())
    data = json.loads(review.read_text()) if review else {}
    if review and data.get('source_commit') != manifest.get('git', {}).get('commit'):
        raise ValueError('review commit mismatch')
    areas = data.get('areas', {})
    if not isinstance(areas, dict) or set(areas) - AREAS.keys():
        raise ValueError('unknown review area')
    if any(status not in ('not_checked', 'partially_reviewed', 'reviewed_with_findings') for status in areas.values()):
        raise ValueError('unsupported review status')
    findings = data.get('findings', [])
    if not isinstance(findings, list):
        raise ValueError('invalid findings')
    ids = set()
    for f in findings:
        if not isinstance(f, dict) or not isinstance(f.get('id'), str) or f['id'] in ids:
            raise ValueError('invalid finding id')
        ids.add(f['id'])
        if f.get('area') not in AREAS or f.get('severity') not in ('HIGH', 'MEDIUM', 'LOW'):
            raise ValueError('invalid classification')
        if f.get('status') not in ('static_issue', 'needs_validation'):
            raise ValueError('invalid evidence status')
        for key in ('title', 'evidence', 'impact', 'recommendation', 'verification'):
            if not isinstance(f.get(key), str) or not f[key].strip():
                raise ValueError('missing review evidence')
    output = dict(schema_version=1, source_commit=manifest.get('git', {}).get('commit'),
        scanner_execution_status=manifest.get('status', 'unknown'),
        overall='readiness_not_established', review_method=data.get('method', 'not_performed'),
        areas={key: areas.get(key, 'not_checked') for key in AREAS}, findings=findings)
    lines = ['# Оценка качества и безопасности приложения', '',
        '**Общая готовность не установлена.** Автоматическое сканирование не заменяет '
        'оценку авторизации, бизнес-правил, конкурентных операций и работающей инфраструктуры.', '',
        'Commit: ' + safe(output['source_commit']) + '.', '',
        'Статус выполнения сканеров: ' + safe(output['scanner_execution_status']) + '.', '',
        'Метод дополнительного разбора: ' + safe(output['review_method']) + '.', '',
        'static_issue — дефект установлен чтением указанного кода; исполнение приложения '
        'не проверено. needs_validation — риск требует отдельного воспроизведения.', '',
        '## Области оценки', '', '| Область | Состояние |', '| --- | --- |']
    lines += [f'| {title} | {output["areas"][key]} |' for key, title in AREAS.items()]
    for f in findings:
        lines += ['', f'## {safe(f["id"])} — {safe(f["title"])}', '',
                  f'Приоритет разбора: {safe(f["severity"])}. Статус: {safe(f["status"])}.', '']
        for label, key in [('Доказательство', 'evidence'), ('Последствие', 'impact'),
                           ('Исправление', 'recommendation'), ('Проверка исправления', 'verification')]:
            lines += [label + ': ' + safe(f[key]), '']
    lines += ['', '## Связанные результаты', '',
              '[Сканеры](review.md), [манифест](run.json), [нормативная трассировка](controls-kz.md).', '',
              'Статусы областей являются результатами отдельного разбора, а не выводятся '
              'из количества совпадений Semgrep. Непроверенные области не считаются пройденными.']
    if (reports / 'context-java.json').is_file():
        context = json.loads((reports / 'context-java.json').read_text())
        output['java_context'] = dict(status=context.get('status'),
            candidate_chains=len(context.get('findings', [])))
        lines += ['', '## Автоматический контекстный анализ', '',
                  'Статус: ' + safe(context.get('status')) + '. Цепочек для проверки: '
                  + str(len(context.get('findings', []))) + '.', '',
                  '[Цепочки guard → service → repository](context-java.md). '
                  'Это ограниченный автоматический анализ, а не ручное подтверждение авторизации.']
    for name, text in [('project-assessment.json', json.dumps(output, ensure_ascii=False, indent=2)),
                       ('project-assessment.md', '\n'.join(lines))]:
        path = reports / name
        path.write_text(text + '\n')
        path.chmod(0o600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--reports', type=Path, required=True)
    parser.add_argument('--review', type=Path)
    args = parser.parse_args()
    try:
        generate(args.reports, args.review)
    except (OSError, ValueError, TypeError, KeyError):
        parser.exit(2, 'Project assessment not generated: invalid or mismatched evidence.\n')


if __name__ == '__main__':
    main()
