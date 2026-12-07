"""Describe available SCA evidence without treating process success as coverage."""

TYPES = {
    'java': {'jar', 'pom', 'gradle', 'sbt'},
    'javascript': {'npm', 'yarn', 'pnpm', 'bun'},
    'python': {'pip', 'pipenv', 'poetry', 'uv', 'python-pkg', 'conda'},
}
LABELS = {'java': 'Java', 'javascript': 'JavaScript/TypeScript', 'python': 'Python', 'other': 'Другие / тип не определён'}
STATUS_LABELS = {'not_checked': 'Не проверено', 'target_without_packages': 'Цель без данных о пакетах',
                 'package_evidence_reported': 'Есть данные о пакетах'}


def describe(data, manifest):
    # SCA scope is the full source snapshot, independent of the chosen SAST profile.
    inventory = manifest.get('snapshot', {}).get('language_files')
    if isinstance(inventory, dict):
        expected = {key for key in TYPES if inventory.get(key, 0)}
    else:
        expected = set(manifest.get('languages', [])) & TYPES.keys()
    groups = {key: dict(status='not_checked', targets=0, package_records=0, findings=0)
              for key in TYPES if key in expected}
    targets = data.get('Results', [])
    for target in targets:
        kind = target.get('Type')
        key = next((key for key, values in TYPES.items() if isinstance(kind, str) and kind in values), 'other')
        group = groups.setdefault(key, dict(status='not_checked', targets=0, package_records=0, findings=0))
        packages = target.get('Packages') or []
        if not isinstance(packages, list) or any(not isinstance(p, dict) for p in packages):
            raise ValueError('invalid package inventory')
        findings = target.get('Vulnerabilities') or []
        group['targets'] += 1
        resolved = sum(isinstance(p.get('Name'), str) and bool(p['Name']) and
                       isinstance(p.get('Version'), str) and bool(p['Version']) for p in packages)
        group['package_records'] += resolved
        group['unresolved_package_records'] = group.get('unresolved_package_records', 0) + len(packages) - resolved
        group['findings'] += len(findings)
        if resolved or findings:
            group['status'] = 'package_evidence_reported'
        elif group['status'] == 'not_checked':
            group['status'] = 'target_without_packages'
    has_evidence = any(g['status'] == 'package_evidence_reported' for g in groups.values())
    missing = any(g['status'] != 'package_evidence_reported' for g in groups.values())
    return dict(schema_version=1, status='no_package_evidence' if not has_evidence else
                'partial' if missing else 'evidence_reported', completeness='not_established',
                targets_reported=len(targets), ecosystems=groups)


def markdown(info):
    lines = ['### Покрытие зависимостей', '',
             '| Язык / экосистема | Доступные доказательства | Целей | Записей с именем и версией |',
             '| --- | --- | ---: | ---: |']
    for key, group in info['ecosystems'].items():
        lines.append(f"| {LABELS[key]} | {STATUS_LABELS[group['status']]} | {group['targets']} | "
                     + (str(group['package_records']) if group['status'] == 'package_evidence_reported' else 'Не определено') + ' |')
    if not info['ecosystems']:
        lines += ['| Не определён | Нет данных об экосистемах и пакетах | 0 | Не определено |']
    lines += ['', '**Полнота дерева зависимостей не установлена.** Наличие целей и записей '
              'не подтверждает разрешение всех прямых и транзитивных зависимостей. '
              'Ноль сигналов относится только к доступным данным.', '']
    if any(g['status'] != 'package_evidence_reported' for g in info['ecosystems'].values()) or not info['ecosystems']:
        lines += ['Для непроверенных экосистем предоставьте поддерживаемый lock-файл или артефакт '
                  'из доверенной сборки в сканируемом каталоге. Анализ SBOM требует отдельного '
                  'подключения Trivy sbom; текущий fs-запуск его не выполняет. '
                  'SecureCode не запускает сборку автоматически.', '']
    return lines
