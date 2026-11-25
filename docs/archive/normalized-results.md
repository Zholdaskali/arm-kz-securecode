# Общий формат результатов v1

Первый небольшой этап развития после [аудита](development-audit.md).
Нормализатор использует Python stdlib и существующие валидаторы. Работает
локально, не запускает приложение/сканеры, не обращается к сети и не импортирует
данные в DefectDojo. Существующий native reimport остаётся отдельным адаптером.

```bash
python3 scripts/normalize_results.py \
  --reports reports/dojo-acceptance-1794568498/java-reappeared \
  --project java-pilot \
  --output reports/normalized-java.json
```

`--reports` содержит `run.json` и native отчёты рядом либо в `raw/`.
Используйте приватный каталог одного завершившегося запуска, включая завершившийся
с ошибкой. Не запускайте нормализацию одновременно с записью в этот каталог.
`--project` — явный локальный ID; регистрация в реестре/API этим CLI не проверяется.
`--output` — новый файл в существующем каталоге; существующий файл или symlink
не перезаписывается, права нового файла 0600. Все результаты остаются конфиденциальными.

## Контракт верхнего уровня

| Поле | Значение |
| --- | --- |
| `schema_version` | `1`; изменения несовместимого формата потребуют новой версии |
| `project_id`, `scan_id` | Переданный ID проекта, `run_id` исходного запуска |
| `source_commit`, `snapshot_sha256` | Git SHA либо null, обязательный SHA-256 снимка |
| `started_at`, `profile`, `languages` | Время с timezone, fast/full, выбранные поддерживаемые языки |
| `rules_sha256`, `rule_catalog_version` | Digest и версия набора правил исходного запуска |
| `normalizer_catalog_version` | Версия локального каталога, из которого взяты текущие рекомендации |
| `manifest` | Путь `run.json` и SHA-256 точных входных байтов |
| `status` | `complete` / `incomplete`: состояние выполнения выбранного набора, не безопасность приложения |
| `scanners` | Три базовые записи и необязательный FindSecBugs: status, count, image/digest, report hash/path, coverage, reason |
| `findings` | Единые записи потенциальных проблем; без текста кода и значений секретов |
| `evidence_gaps` | Например, отсутствует commit или image; необходимы для будущей оценки достаточности evidence |
| `quality_status` | `not_checked`: анализаторы качества ещё не подключены |
| `legal_compliance_established` | `false`; нормализатор юридическое соответствие не устанавливает |

`complete` допускается в fast при явно пропущенном Trivy. Состояние этого
инструмента — `not_checked`, число находок — **null**, не 0.
Если исходный манифест содержит `findsecbugs`, его результат также сохраняется.
Не настроенный/неприменимый анализ байткода имеет `not_checked` и count=null;
завершённый — отдельные SAST-находки с priority 1/2/3 → HIGH/MEDIUM/LOW.
Место помечено `location_basis=bytecode_debug_metadata` и может требовать поиска
в исходниках модуля. Источник — очищенный `findsecbugs.json` рядом с `run.json`;
его SHA проверяется по манифесту. Совпадения с Semgrep не объединяются.
Ошибка/таймаут в исходном манифесте, отсутствующий или некорректный отчёт дают
`error` соответствующего инструмента и общий `incomplete`.
Здоровые результаты остальных инструментов сохраняются. Неудачный run.json
не становится успешным из-за наличия старых корректных JSON.

`scanners.trivy.dependency_coverage` показывает доступные данные по экосистемам:
`not_checked`, `target_without_packages` или `package_evidence_reported`.
Источник ожидаемых языков — полный снимок, а не выбранный SAST-профиль.
Поле `completeness` остаётся `not_established`; успешное выполнение Trivy
не является утверждением полноты дерева зависимостей.
`scanners.semgrep.scope` сохраняет SHA явной scope-конфигурации, счётчики
и `manifest_pointer=/sast_scope`; полный набор причин доступен в `run.json`.
[Формат и ограничения](coverage-and-sast-scope.md).

Коды CLI: 0 — нормализация выбранного набора завершена; 2 — неполный набор
(записывается JSON с доступными результатами) либо недопустимый вход/путь вывода
(новый JSON не создаётся). Ошибки не включают исходные значения или traceback.

## Finding

| Поле | Контракт |
| --- | --- |
| `scanner`, `category`, `domain` | semgrep/sast, trivy/sca, gitleaks/secret; domain сейчас security |
| `rule_id` | ID Semgrep/Gitleaks либо CVE/идентификатор Trivy |
| `severity`, `raw_severity` | Общий уровень и native уровень, если он существует |
| `location` | Относительный POSIX path и строка либо null для зависимости |
| `package` | Для SCA: name, installed_version, fixed_version; иначе null |
| `fingerprint` | SHA-256 инструмента, правила, пути/строки, пакета/версии |
| `review_status` | `needs_review`; нормализация не подтверждает находку |
| `title`, `recommendation` | Локальный каталог Semgrep либо нейтральное приглашение к ручной проверке |
| `evidence` | Относительный путь native отчёта, SHA-256 точных байтов, JSON Pointer находки |

Пример сокращённой записи:

```json
{
  "scanner": "semgrep",
  "category": "sast",
  "domain": "security",
  "rule_id": "rules.java-insecure-md5",
  "severity": "MEDIUM",
  "raw_severity": "WARNING",
  "location": {"path": "src/App.java", "line": 10},
  "package": null,
  "review_status": "needs_review",
  "evidence": {"path": "raw/semgrep.json", "sha256": "<64 hex>", "pointer": "/results/0"}
}
```

Сопоставление severity: Semgrep ERROR → HIGH, WARNING → MEDIUM, INFO → INFO.
Это политика формата, не оценка эксплуатируемости. Trivy сохраняет native
CRITICAL/HIGH/MEDIUM/LOW/INFO/UNKNOWN. У Gitleaks нет native severity, поэтому
UNKNOWN; существующая политика CI по секретам не меняется.
Отсутствующая исправленная версия Trivy представляется null, находка сохраняется.

Fingerprint — подсказка для группировки, не ID DefectDojo и не доказательство
уникальности. Изменение строки/пути/версии может изменить fingerprint; разные
секреты на одной строке могут его разделять. Отдельные native occurrences
сохраняются с их evidence pointers. Решения triage и дедупликация DefectDojo
этим значением не перезаписываются.

## Доказательства и границы

- Оригиналы сохраняются без изменений. Общий отчёт включает только allowlist полей;
  Secret/Match, scanner messages, code snippets, commit messages, произвольные
  описания/CVSS/references в него не копируются.
- Неотредактированный Secret Gitleaks отклоняется существующим валидатором;
  результат инструмента считается ошибочным, остальные результаты сохраняются.
- Поддержаны файлы до 32 MiB, только regular files без leaf-symlink; raw-directory
  symlink отклоняется. Пути findings не могут выходить за исходники через `..`
  или произвольный абсолютный путь. Это не sandbox произвольных пользовательских
  загрузок: входные каталоги должны оставаться доверенными и приватными.
- SHA-256 подтверждает точные прочитанные байты. Нормализатор не доказывает, что
  вход создал именно доверенный сканер; подпись/provenance и неизменяемое хранилище
  относятся к следующим этапам.
- Проверка coverage Semgrep требует просмотренных файлов выбранных языков,
  но полного покрытия приложения не доказывает. `coverage=not_established`
  запрещает использовать этот формат как основание безусловного full-coverage PASS.
- Git SHA может отсутствовать для обычной папки исходников; остаётся snapshot hash
  и `source_commit_unavailable` в gaps. Требующий Git SHA контроль должен считать
  это недостаточными данными.
- История решений и native Finding ID ведутся в DefectDojo. Контроли и пять
  compliance-статусов относятся к отдельному Python CLI, Java Quality — к
  опциональным анализаторам. Общий формат используется внутри GitLab CI;
  отдельный сервер или база SecureCode для него не требуются.

Проверки:

```bash
python3 -m unittest discover -s tests -p test_normalize_results.py -v
python3 -m unittest discover -s tests -v
```
