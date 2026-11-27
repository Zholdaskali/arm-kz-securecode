> После реорганизации реализации перенесены из `scripts/` в `securecode/`. Прежние команды сохранены. Актуальные пути: [карта проекта](../../STRUCTURE.md).

# Карта Python-файлов SecureCode

Срез исходников на 24 ноября 2026. Описан код проекта, доступный через `rg --files`: без скачанных правил, приватного `.state`, временных файлов `reports` и кода стороннего Dojo. Таблицы покрывают все найденные Python-файлы этого среза. Количество файлов и методов не является оценкой качества или числом прошедших тестов.

## Сначала понять эти файлы

| Шаг | Файл | Роль |
| --- | --- | --- |
| 1 | `lab/security-demo/manage.py` | Открыть стенд или создать демонстрационный pipeline |
| 2 | `scripts/ci_scan.py` | Вход из CI и экспорт результатов |
| 3 | `scripts/run_scan.py` | Организовать проверку и параллельные контейнеры |
| 4 | `scripts/validate_reports.py` | Проверить контракты JSON |
| 5 | `scripts/render_report.py` | Объяснить сигналы в Markdown |
| 6 | `scripts/ci_gate.py` | Применить политику блокировки |
| 7 | `scripts/ci_publish.py` | При разрешённых условиях вызвать импорт Dojo |
| 8 | `scripts/dojo_import.py` | Импортировать отчёты и связать сущности |
| 9 | `scripts/sast_lifecycle.py` | Узнать повтор SAST и постоянный случай |
| 10 | `infra/defectdojo/ui/securecode_ui/views.py` | Показать данные и принять ручное решение |

Файлы не обязательно исполняются строго друг за другом в этой таблице: некоторые импортируются как модули.

## Основная цепочка вызовов

```text
GitLab job
  ci_scan.py
    scan.sh                       ← Bash, только запускает Python
      run_scan.py
        source_snapshot.py       ← стабильные исходники
        language_profiles.py     ← языки и правила
        sast_scope.py            ← область SAST
        контейнер OpenGrep       ← отдельный готовый движок
        контейнер Trivy
        контейнер Gitleaks
        validate_reports.py / render_report.py
    ci_gate.py                    ← report/high/strict/reviewed
  ci_publish.py
    dojo_client.py + dojo_import.py
      sast_lifecycle.py          ← постоянные SAST-случаи
    dojo_report.py               ← центральная сводка
  check_demo.py                   ← только в учебном приложении

Dojo/Django
  urls.py → views.py
    case_cards.py / work_queue.py / dashboard.py
    decision_form.py → сохранение решения в штатных моделях Dojo
```

`normalize_results.py` — отдельный преобразователь в общий формат. Его наличие не означает, что Dojo импортирует только этот общий JSON: интеграция также использует нативные форматы сканеров.

## Как отличать типы Python-файлов

- **CLI-скрипт** имеет точку входа и параметры, выполняет задачу при запуске.
- **Модуль** импортируется другим кодом. Запуск такого файла может ничего полезного не сделать.
- **Django-модуль** загружает сервер Dojo. Его не нужно запускать через `python views.py`.
- **Unit-тест** проверяет отдельное поведение. Некоторые тесты создают временные файлы или подпроцессы: это не обещание отсутствия эффектов.
- **Live-тест** обращается к настоящим сканерам/сервисам и может создавать записи, изменять тестовое состояние или загружать данные.
- **Fixture** — намеренно опасный или безопасный код для чтения сканером. Его не надо исполнять как приложение.
- **Сборщик документации** создаёт презентацию или диаграмму и не участвует в CI-проверке приложения.

Колонка `__main__` ниже — только синтаксическая подсказка, не разрешение запускать файл и не гарантия отсутствия действий на уровне импорта.

Всего в карте: **138 Python-файлов**.

## Основная логика: scripts/

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [scripts/benchmark_snapshot.py](../../scripts/benchmark_snapshot.py) | Измеряет повторную подготовку изолированного снимка исходников. Не очищает системные кеши и не исполняет приложение. | есть __main__ |
| [scripts/check_application.py](../../scripts/check_application.py) | Разовая полная оценка чистого checkout на заданном SHA: предварительные проверки, сканирование и отдельный отчёт. Не собирает и не развёртывает приложение. | есть __main__ |
| [scripts/ci_gate.py](../../scripts/ci_gate.py) | Применяет report/high/strict/reviewed к проверенным результатам, учитывает адресные исключения и возвращает код решения CI. | есть __main__ |
| [scripts/ci_publish.py](../../scripts/ci_publish.py) | Публикует отчёт защищённой основной ветки в Dojo. Проверяет SHA и условия публикации, экспортирует квитанцию и центральную сводку. | есть __main__ |
| [scripts/ci_scan.py](../../scripts/ci_scan.py) | Адаптер CI: проверяет входной checkout и выходной каталог, запускает scan.sh и gate, экспортирует артефакты. | есть __main__ |
| [scripts/community_metadata.py](../../scripts/community_metadata.py) | Разбирает YAML закреплённых правил в контейнере и строит проверяемый каталог метаданных. Не предназначен для обычного host-запуска. | нет __main__ |
| [scripts/community_patches.py](../../scripts/community_patches.py) | Хранит точечные поправки Community-правил и применение закреплённых изменений. Это модуль, не отдельный сканер. | нет __main__ |
| [scripts/community_rules.py](../../scripts/community_rules.py) | Проверяет комплект правил, пути, хеши и каталог. Возвращает метаданные и пояснения правил. | нет __main__ |
| [scripts/compare_java_rules.py](../../scripts/compare_java_rules.py) | Сравнивает два JSON-отчёта по разметке OWASP Java, считает TP/FP/FN/TN. Не официальный scorecard OWASP. | есть __main__ |
| [scripts/context_java.py](../../scripts/context_java.py) | Запускает опциональный AST-анализ Java на отдельно проверенном снимке. Работает с анализатором JavaContext.java, а не с AI. | есть __main__ |
| [scripts/controls_report.py](../../scripts/controls_report.py) | Формирует черновую трассировку технических доказательств по матрице контролей. Не подтверждает юридическое соответствие. В текущую презентацию не включён. | есть __main__ |
| [scripts/dependency_coverage.py](../../scripts/dependency_coverage.py) | Объясняет, какие сведения о зависимостях доступны, и где SCA неполон. Успех процесса не считает доказательством полного покрытия. | нет __main__ |
| [scripts/dojo_client.py](../../scripts/dojo_client.py) | API-клиент Dojo: запросы, ошибки, ограничение адреса и перенаправлений при работе с токеном. | нет __main__ |
| [scripts/dojo_import.py](../../scripts/dojo_import.py) | Готовит и отправляет нативные отчёты в Dojo, очищает опасные данные, ограничивает область reimport, формирует квитанцию. | есть __main__ |
| [scripts/dojo_report.py](../../scripts/dojo_report.py) | Получает связанную с доказательствами центральную сводку Dojo и формирует HTML. Это отчёт, не запуск сканеров. | есть __main__ |
| [scripts/finding_guidance.py](../../scripts/finding_guidance.py) | Готовит пояснение и рекомендации по метаданным правила. Не использует LLM и не доказывает эксплуатацию. | нет __main__ |
| [scripts/gate_exceptions.py](../../scripts/gate_exceptions.py) | Определяет идентичность SAST-находки для CI и применяет адресные решения, снимающие блокировку. Сами сигналы не удаляет. | нет __main__ |
| [scripts/java_bytecode.py](../../scripts/java_bytecode.py) | Проверяет и подготавливает доверенные Java-артефакты, запускает SpotBugs/FindSecBugs, разбирает отчёт. Не компилирует приложение. | нет __main__ |
| [scripts/java_profile_quality.py](../../scripts/java_profile_quality.py) | Оценивает весь закреплённый Java-набор по разметке. Не превращает severity в готовую блокирующую политику. | есть __main__ |
| [scripts/language_profiles.py](../../scripts/language_profiles.py) | Выбирает разрешённые языковые профили и наборы правил, собирает параметры SAST и проверяет покрытие. | нет __main__ |
| [scripts/normalize_results.py](../../scripts/normalize_results.py) | Преобразует завершённые приватные отчёты в общий версионируемый JSON без кода и значений секретов. Не запускает сканеры и не меняет оригиналы. | есть __main__ |
| [scripts/release_bundle.py](../../scripts/release_bundle.py) | Собирает и проверяет воспроизводимый архив исходников с хешами. Исключает runtime-состояние и приватные каталоги. Сам по себе не равен commit или deploy. | есть __main__ |
| [scripts/render_project_assessment.py](../../scripts/render_project_assessment.py) | Объединяет сведения о сканировании с доверенным ручным разбором заданного коммита. Авторизация и бизнес-логика без такого разбора остаются непроверенными. | есть __main__ |
| [scripts/render_report.py](../../scripts/render_report.py) | Формирует понятный Markdown review.md: сигналы, места, ограничения и подсказки. Не утверждает, что все сигналы — уязвимости. | есть __main__ |
| [scripts/reviewed_rules.py](../../scripts/reviewed_rules.py) | Проверяет согласованный Java-список блокирующих правил и его соответствие версии движка/хешам. | нет __main__ |
| [scripts/run_scan.py](../../scripts/run_scan.py) | Основной оркестратор: снимок, блокировка общего reports, профили, параллельные контейнеры, статусы, таймауты, публикация файлов результатов. | есть __main__ |
| [scripts/sast_engine.py](../../scripts/sast_engine.py) | Описывает закреплённый OpenGrep и проверяет идентичность отчёта. Имя semgrep.json сохранено для совместимости. | нет __main__ |
| [scripts/sast_lifecycle.py](../../scripts/sast_lifecycle.py) | Связывает SAST-наблюдения с постоянными случаями Dojo, рассчитывает отпечатки и хеш снимка, учитывает повтор/исчезновение/возврат. В коде есть текущая case_schema=2, несмотря на историческое v1 в docstring. | нет __main__ |
| [scripts/sast_scope.py](../../scripts/sast_scope.py) | Ограничивает пути SAST на уже подготовленном снимке. Не является глобальным исключением этих файлов из всех сканеров. | нет __main__ |
| [scripts/scan_provenance.py](../../scripts/scan_provenance.py) | Собирает разрешённые сведения о происхождении проверки: commit, автор, CI и другие метаданные без приватных полей. | нет __main__ |
| [scripts/self_test.py](../../scripts/self_test.py) | Реальные контрактные проверки сканеров на искусственных примерах. Не исполняет и не собирает код ловушек. | есть __main__ |
| [scripts/setup_community_rules.py](../../scripts/setup_community_rules.py) | Устанавливает закреплённые Community-правила: проверяет upstream commit, хеши, поправки, каталог и лицензию. Повторно использует корректную установку. | есть __main__ |
| [scripts/setup_dojo.py](../../scripts/setup_dojo.py) | Первичная подготовка локального Dojo и ограниченной CI-учётной записи. Меняет состояние стенда, не команда повседневного открытия UI. | есть __main__ |
| [scripts/setup_opengrep.py](../../scripts/setup_opengrep.py) | Получает OpenGrep с закреплённым хешем и собирает его Docker-образ. Может загружать файлы и собирать образ. | есть __main__ |
| [scripts/source_snapshot.py](../../scripts/source_snapshot.py) | Создаёт ограниченный приватный снимок исходников, чтобы анализ видел стабильные файлы. Не исполняет приложение. | нет __main__ |
| [scripts/test_community_regressions.py](../../scripts/test_community_regressions.py) | Запускает реальный OpenGrep для поправок Community, считает TP/FP/FN/TN, отличает известные пропуски от новых. | есть __main__ |
| [scripts/test_java_gate.py](../../scripts/test_java_gate.py) | Проверяет на живых сканерах согласованный Java gate и безопасные/опасные примеры. | есть __main__ |
| [scripts/test_java_rules.py](../../scripts/test_java_rules.py) | Smoke-проверка готовых правил на небольшом размеченном наборе для выбранного профиля. | есть __main__ |
| [scripts/test_rules.py](../../scripts/test_rules.py) | Обёртка smoke-проверок всех поддерживаемых языковых профилей или одного выбранного. | есть __main__ |
| [scripts/validate_reports.py](../../scripts/validate_reports.py) | Проверяет структуру и обязательные поля отчётов сканеров без вывода секретных значений. | есть __main__ |

## Серверная часть и настройки Dojo

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [infra/defectdojo/ui/local_settings.py](../../infra/defectdojo/ui/local_settings.py) | Настройки Django для подключения UI, маршрутов, шаблонов и поведения локального Dojo. Загружает сервер, не CLI-команда. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/__init__.py](../../infra/defectdojo/ui/securecode_ui/__init__.py) | Обозначает Python-пакет расширения UI. Не команда запуска. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/case_cards.py](../../infra/defectdojo/ui/securecode_ui/case_cards.py) | Строит навигационные карточки категорий и компонентов, суммы сигналов и отдельные CVE. Решения остаются у случаев. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/dashboard.py](../../infra/defectdojo/ui/securecode_ui/dashboard.py) | Считает метрики опубликованных данных и строит диаграммы UI. Не измеряет истинную точность сканеров. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/decision_form.py](../../infra/defectdojo/ui/securecode_ui/decision_form.py) | Форма ручного решения: статусы, обоснование, срок и время Алматы. Отдельна от исключений CI. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/middleware.py](../../infra/defectdojo/ui/securecode_ui/middleware.py) | Перенаправляет вход штатного dashboard в проектный обзор SecureCode. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/urls.py](../../infra/defectdojo/ui/securecode_ui/urls.py) | Маршруты страниц: проекты, коммиты, запуски, сигналы, архив, очередь и форма разбора. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/views.py](../../infra/defectdojo/ui/securecode_ui/views.py) | Обработчики страниц: доступы, происхождение и группировка запусков, очередь, отчёты и сохранение решений. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/work_queue.py](../../infra/defectdojo/ui/securecode_ui/work_queue.py) | Группирует рабочую очередь и статусы для показа. Сам по себе не реализует идентичность уязвимости и перенос решений между коммитами. | нет __main__ |

## Локальный стенд и демонстрация

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [lab/local-gitlab/check_traps.py](../../lab/local-gitlab/check_traps.py) | Проверяет ожидаемые ловушки исторического Django-стенда. Остальные upstream-находки не объявляет ложными. | есть __main__ |
| [lab/local-gitlab/manage.py](../../lab/local-gitlab/manage.py) | Старый launcher. При активной controlled-demo перенаправляет start/demo/results/stop на новое демо, блокирует старые setup/sync/mr. | есть __main__ |
| [lab/local-gitlab/prepare_app.py](../../lab/local-gitlab/prepare_app.py) | Добавляет неисполняемые ловушки в исторический импортированный Django checkout. | есть __main__ |
| [lab/local-gitlab/provision.py](../../lab/local-gitlab/provision.py) | Историческая подготовка GitLab-проектов, защищённой main и shell-runner, API и push-хелперы. Некоторые функции импортирует новый launcher. | есть __main__ |
| [lab/local-gitlab/setup.py](../../lab/local-gitlab/setup.py) | Первичная установка исторического Mac ARM64-стенда. Может загружать и создавать компоненты, для текущей демонстрации напрямую не запускать. | есть __main__ |
| [lab/local-gitlab/smoke_mr.py](../../lab/local-gitlab/smoke_mr.py) | Исторический сценарий создания локального MR для fast-проверки. MR не сливает. Это действие в GitLab, а не обычный unit-тест. | есть __main__ |
| [lab/security-demo/application/check_demo.py](../../lab/security-demo/application/check_demo.py) | Проверяет ожидаемые SQL/команды/крипто/XML/пути/секреты/CVE и безопасные примеры по JSON сканеров. Записывает диагностические пропуски отдельно, не исполняет Java. | есть __main__ |
| [lab/security-demo/manage.py](../../lab/security-demo/manage.py) | Текущий launcher: start/scan/results/stop. start открывает сервисы и Runner, scan создаёт pipeline main, results смотрит сохранённый launcher-ом запуск. | есть __main__ |

## Unit- и Django-тесты

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [infra/defectdojo/ui/securecode_ui/test_case_cards.py](../../infra/defectdojo/ui/securecode_ui/test_case_cards.py) | Django/unit-тесты карточек категорий и случаев. Методов test_*: 2. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/test_dashboard.py](../../infra/defectdojo/ui/securecode_ui/test_dashboard.py) | Django/unit-тесты метрик dashboard. Методов test_*: 10. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/test_decisions.py](../../infra/defectdojo/ui/securecode_ui/test_decisions.py) | Django/unit-тесты формы и условий ручных решений. Методов test_*: 4. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/test_queue.py](../../infra/defectdojo/ui/securecode_ui/test_queue.py) | Django/unit-тесты группировки рабочей очереди. Методов test_*: 9. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/test_sca_cards.py](../../infra/defectdojo/ui/securecode_ui/test_sca_cards.py) | Django/unit-тесты компонентных карточек и отдельных CVE. Методов test_*: 3. | нет __main__ |
| [infra/defectdojo/ui/securecode_ui/tests.py](../../infra/defectdojo/ui/securecode_ui/tests.py) | Django/unit-тесты импорта UI и проектной истории. Методов test_*: 10. | нет __main__ |
| [tests/test_check_application.py](../../tests/test_check_application.py) | Тесты входного checkout, SHA и отдельного анализа приложения. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_ci_gate.py](../../tests/test_ci_gate.py) | Тесты политики CI и кодов блокировки. Методов test_*: 8 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_ci_publish.py](../../tests/test_ci_publish.py) | Тесты условий защищённой публикации в Dojo. Методов test_*: 4 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_ci_scan.py](../../tests/test_ci_scan.py) | Тесты CI-адаптера, путей, профилей и артефактов. Методов test_*: 2 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_community_install.py](../../tests/test_community_install.py) | Тесты установки и повторного использования правил. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_community_patches.py](../../tests/test_community_patches.py) | Тесты точечных изменений Community-правил. Методов test_*: 11 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_community_rules.py](../../tests/test_community_rules.py) | Тесты целостности и метаданных Community-набора. Методов test_*: 4 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_compare_java_rules.py](../../tests/test_compare_java_rules.py) | Тесты сопоставления отчётов с Java-разметкой. Методов test_*: 3 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_controlled_demo.py](../../tests/test_controlled_demo.py) | Тесты контракта ожидаемых демонстрационных ловушек. Методов test_*: 1 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_controls_report.py](../../tests/test_controls_report.py) | Тесты черновой матрицы и технических доказательств. Методов test_*: 11 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_dojo_client.py](../../tests/test_dojo_client.py) | Тесты API-клиента и ограничений передачи токена. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_dojo_import.py](../../tests/test_dojo_import.py) | Тесты плана импорта, очистки и области reimport. Методов test_*: 6 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_dojo_report.py](../../tests/test_dojo_report.py) | Тесты центрального отчёта и экспорта. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_dojo_ui_settings.py](../../tests/test_dojo_ui_settings.py) | Тесты настроек расширения Dojo. Методов test_*: 4 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_finding_guidance.py](../../tests/test_finding_guidance.py) | Тесты пояснений правил. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_gate_exceptions.py](../../tests/test_gate_exceptions.py) | Тесты адресных исключений gate. Методов test_*: 6 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_gitleaks_contract.py](../../tests/test_gitleaks_contract.py) | Тесты контракта отчёта Gitleaks. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_java_analyzer_measurement.py](../../tests/test_java_analyzer_measurement.py) | Тесты метрик Java-анализаторов. Методов test_*: 3 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_java_bytecode.py](../../tests/test_java_bytecode.py) | Тесты Java-байткода и FindSecBugs. Методов test_*: 7 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_java_context.py](../../tests/test_java_context.py) | Тесты опционального AST-контекста Java. Методов test_*: 7 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_java_gate_evaluation.py](../../tests/test_java_gate_evaluation.py) | Тесты оценки Java gate. Методов test_*: 1 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_java_profile_quality.py](../../tests/test_java_profile_quality.py) | Тесты качества Java-профиля по разметке. Методов test_*: 6 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_java_rules_runner.py](../../tests/test_java_rules_runner.py) | Тесты запуска Java-регрессий. Методов test_*: 3 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_lab_manage.py](../../tests/test_lab_manage.py) | Тесты управления локальным стендом. Методов test_*: 10 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_lab_traps.py](../../tests/test_lab_traps.py) | Тесты ожиданий исторических ловушек. Методов test_*: 6 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_language_profiles.py](../../tests/test_language_profiles.py) | Тесты выбора языков и правил. Методов test_*: 5 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_mitigation_guidance.py](../../tests/test_mitigation_guidance.py) | Тесты рекомендаций по устранению/проверке. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_normalize_results.py](../../tests/test_normalize_results.py) | Тесты общего формата результатов. Методов test_*: 13 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_project_assessment.py](../../tests/test_project_assessment.py) | Тесты отдельного ручного разбора приложения. Методов test_*: 3 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_release_bundle.py](../../tests/test_release_bundle.py) | Тесты сборки и проверки исходной поставки. Методов test_*: 3 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_render_report.py](../../tests/test_render_report.py) | Тесты Markdown-отчёта. Методов test_*: 5 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_reviewed_gate.py](../../tests/test_reviewed_gate.py) | Тесты закреплённого блокирующего списка. Методов test_*: 5 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_sast_engine.py](../../tests/test_sast_engine.py) | Тесты идентичности SAST-движка. Методов test_*: 21 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_sast_lifecycle.py](../../tests/test_sast_lifecycle.py) | Тесты идентичности случаев и повторов SAST. Методов test_*: 9 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_sast_scope.py](../../tests/test_sast_scope.py) | Тесты области путей SAST. Методов test_*: 4 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_scan_provenance.py](../../tests/test_scan_provenance.py) | Тесты происхождения проверки. Методов test_*: 3 (не количество фактически выполненных тестов). | нет __main__ |
| [tests/test_scan_security.py](../../tests/test_scan_security.py) | Тесты ограничений безопасности запуска. Методов test_*: 10 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_scan_sh.py](../../tests/test_scan_sh.py) | Тесты shell-точки входа. Методов test_*: 1 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_self_test.py](../../tests/test_self_test.py) | Тесты контрактных self-test сценариев. Методов test_*: 5 (не количество фактически выполненных тестов). | есть __main__ |
| [tests/test_snapshot_benchmark.py](../../tests/test_snapshot_benchmark.py) | Тесты снимков и их измерений. Методов test_*: 2 (не количество фактически выполненных тестов). | нет __main__ |

## Live-проверки и интеграционные сценарии

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [tests/live_case_lifecycle.py](../../tests/live_case_lifecycle.py) | Сквозная проверка идентичности SAST-случаев и повторных наблюдений. | есть __main__ |
| [tests/live_case_ui.py](../../tests/live_case_ui.py) | Сквозная проверка страниц категорий и отдельных случаев. | нет __main__ |
| [tests/live_dojo_acceptance.py](../../tests/live_dojo_acceptance.py) | Интеграционная приёмка Dojo и публикации результатов. | есть __main__ |
| [tests/live_dojo_decision.py](../../tests/live_dojo_decision.py) | Проверка оформления решений через Dojo. | нет __main__ |
| [tests/live_dojo_queue.py](../../tests/live_dojo_queue.py) | Проверка рабочей очереди Dojo. | нет __main__ |
| [tests/live_dojo_run_isolation.py](../../tests/live_dojo_run_isolation.py) | Проверка разделения отчётов разных запусков. | есть __main__ |
| [tests/live_dojo_ui.py](../../tests/live_dojo_ui.py) | Проверка страниц и интерфейса Dojo. | нет __main__ |
| [tests/live_friendly_finding.py](../../tests/live_friendly_finding.py) | Проверка удобной карточки/формы разбора, поведения и прав. | нет __main__ |
| [tests/live_java_analyzer_comparison.py](../../tests/live_java_analyzer_comparison.py) | Измерение и сравнение Java-анализаторов на подготовленных наборах. | есть __main__ |
| [tests/live_priority_gate.py](../../tests/live_priority_gate.py) | Историческая живая проверка приоритетной gate-политики. | есть __main__ |
| [tests/live_project_overview.py](../../tests/live_project_overview.py) | Проверка проектного обзора и счётчиков. | нет __main__ |
| [tests/live_sast_lifecycle.py](../../tests/live_sast_lifecycle.py) | Сквозная проверка связи запусков, наблюдений и постоянных SAST-проблем. | есть __main__ |
| [tests/live_sca_cards.py](../../tests/live_sca_cards.py) | Проверка компонентных SCA-карточек и решений по отдельным CVE. | нет __main__ |
| [tests/live_ui_navigation.py](../../tests/live_ui_navigation.py) | Обход страниц и ссылок, проверка навигации и разделения проектов. | нет __main__ |

## Python-примеры и ловушки

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [examples/python-demo/app.py](../../examples/python-demo/app.py) | Искусственный код для статического анализа: app. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/community/python/hashes.py](../../tests/community/python/hashes.py) | Искусственный код для статического анализа: hashes. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/import-alias.py](../../tests/python-rules/import-alias.py) | Искусственный код для статического анализа: import alias. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-dynamic-evaluation.py](../../tests/python-rules/python-dynamic-evaluation.py) | Искусственный код для статического анализа: dynamic evaluation. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-flask-sql-input.py](../../tests/python-rules/python-flask-sql-input.py) | Искусственный код для статического анализа: flask sql input. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-insecure-tempfile.py](../../tests/python-rules/python-insecure-tempfile.py) | Искусственный код для статического анализа: insecure tempfile. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-pickle-deserialization.py](../../tests/python-rules/python-pickle-deserialization.py) | Искусственный код для статического анализа: pickle deserialization. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-shell-enabled.py](../../tests/python-rules/python-shell-enabled.py) | Искусственный код для статического анализа: shell enabled. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-tls-verification-disabled.py](../../tests/python-rules/python-tls-verification-disabled.py) | Искусственный код для статического анализа: tls verification disabled. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-unsafe-yaml.py](../../tests/python-rules/python-unsafe-yaml.py) | Искусственный код для статического анализа: unsafe yaml. Это входные данные сканера, не команда эксплуатации. | нет __main__ |
| [tests/python-rules/python-weak-hash.py](../../tests/python-rules/python-weak-hash.py) | Искусственный код для статического анализа: weak hash. Это входные данные сканера, не команда эксплуатации. | нет __main__ |

## Документация и презентация

| Файл | Что делает | Точка входа |
| --- | --- | --- |
| [docs/defense/tools/build.py](../../docs/defense/tools/build.py) | Основной офлайн-сборщик презентации: общая геометрия, HTML, PNG/PDF и PPTX. Последовательно применяет остальные файлы оформления. | нет __main__ |
| [docs/defense/tools/closing.py](../../docs/defense/tools/closing.py) | Убирает прежние заключительные разделы, добавляет слайд повторного решения и новое закрытие, пересчитывает номера. | нет __main__ |
| [docs/defense/tools/company_focus.py](../../docs/defense/tools/company_focus.py) | Меняет акцент на проблему компании, быстрые сигналы, отчётность и честные границы масштабирования. | нет __main__ |
| [docs/defense/tools/editorial_refresh.py](../../docs/defense/tools/editorial_refresh.py) | Редакционный визуальный стиль: типографика, цвета, формы и основные композиции. | нет __main__ |
| [docs/defense/tools/hierarchy_refresh.py](../../docs/defense/tools/hierarchy_refresh.py) | Схема категории, двух независимых случаев, фрагментов и повторных наблюдений. | нет __main__ |
| [docs/defense/tools/navigation_refresh.py](../../docs/defense/tools/navigation_refresh.py) | Вставляет дерево проект → коммит → запуск → сканеры и обновляет номера. | нет __main__ |
| [docs/defense/tools/pptx_base.py](../../docs/defense/tools/pptx_base.py) | Вспомогательный Open XML-каркас PPTX. Сборщик использует его части; отдельно запускать для финального оформления не нужно. | нет __main__ |
| [docs/defense/tools/project_story.py](../../docs/defense/tools/project_story.py) | Сценарий доклада обо всём проекте, заметки и ссылки на доказательства. | нет __main__ |
| [docs/defense/tools/visual_refresh.py](../../docs/defense/tools/visual_refresh.py) | Промежуточный слой визуальных композиций, поверх которого применяются последующие правки. | нет __main__ |
| [docs/image/render-entity-hierarchy.py](../../docs/image/render-entity-hierarchy.py) | Создаёт диаграмму сущностей в SVG/PNG. Только документация, не анализ приложения. | нет __main__ |

## Какие команды нужны тебе для защиты

Выполнять из корня `Projects/afm-kz-securecode`, Docker Desktop должен работать:

```bash
# Поднять существующие GitLab, Dojo и Runner без нового pipeline
python3 lab/security-demo/manage.py start

# Создать новый pipeline проверки main (действие в GitLab)
python3 lab/security-demo/manage.py scan

# Посмотреть сохранённый launcher-ом запуск
python3 lab/security-demo/manage.py results

# Остановить стенд с сохранением данных
python3 lab/security-demo/manage.py stop
```

Для чтения параметров CI-адаптера без запуска анализа:

```bash
python3 scripts/ci_scan.py --help
```

Отдельный локальный анализ исходников — через установленную точку входа:

```bash
SOURCE_DIR="/полный/путь/к/checkout" bash scripts/scan.sh
```

Это реальный запуск сканеров и создание файлов в `reports`, а не команда просмотра. Для демонстрационного проекта с уже проверенным pipeline новый запуск необязателен.

## Что не нужно запускать наугад

- `lab/local-gitlab/setup.py` и `provision.py`: историческая подготовка, может менять стенд. Не команда открытия текущего демо.
- `scripts/setup_dojo.py`: первоначальная настройка, не ежедневный запуск.
- `tests/live_*.py`: часть сценариев обращается к Docker/API, создаёт тестовые продукты, формы и другие объекты. Перед запуском нужно прочитать требования конкретного файла.
- `scripts/setup_opengrep.py` и `setup_community_rules.py`: установка/проверка движка и правил, возможны загрузки и сборка образов.
- `tests/python-rules/*.py`, `examples/python-demo/app.py`: статические ловушки, не запускать для показа.
- `docs/defense/tools/closing.py` и другие слои оформления: используют окружение сборщика. Для пересборки презентации запускается только `python3 docs/defense/tools/build.py`.

## Где главный конфиг и почему это не всё Python

| Файл | Назначение |
| --- | --- |
| `compose.yaml` | Образы и команды контейнеров сканеров |
| `ci/gitlab/securecode.yml` | Подключение SecureCode к GitLab job |
| `lab/security-demo/application/.gitlab-ci.yml` | CI текущего учебного приложения |
| `config/opengrep.lock.json` | Версия и хеши OpenGrep |
| `config/community-rules.lock.json` | Закреплённые правила и хеши |
| `config/java-reviewed-gate.json` | Проверенный блокирующий Java-список |
| `config/security-exceptions.json` | Адресные исключения gate |
| `config/projects.json` | Регистрация приложений для интеграции |
| `infra/defectdojo/ui/templates/` | HTML-шаблоны собственного UI |
| `analyzers/java/JavaContext.java` | Опциональный Java AST-анализатор, не Python и не OpenGrep |

## Как сказать об этом на защите

«Python используется как управляющий слой. Он выбирает профиль и снимок, запускает готовые движки, проверяет результат и связывает его с CI и платформой разбора. Сканирование кода выполняет OpenGrep, зависимостей — Trivy, секретов — Gitleaks. В Dojo наши Python-модули работают внутри Django и обеспечивают навигацию и решения. Тесты и файлы презентации не являются частью проверки приложения».

Сначала достаточно понимать десять файлов из первой таблицы. Полный список нужен как справочник, а не как текст для заучивания.
