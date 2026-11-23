# Источники и порядок чтения

Материалы актуализированы 23 ноября 2026. Внешние ссылки сохранены из предыдущей подготовки, повторная проверка всех сайтов в этой редакции не выполнялась. Приоритет для поведения установленного инструмента имеют локальная конфигурация и сохранённые результаты.

## Свои документы: читать первыми

| Код | Материал | На какой вопрос отвечает |
| --- | --- | --- |
| L1 | [История и приёмка](../01-history.md) | Что именно разработали и что реально проверили? |
| L2 | [Инструменты и доказательства](../02-tools-and-evidence.md) | Почему выбрали технологии и откуда числа? |
| L3 | [Возможности и архитектура](../03-capabilities-and-architecture.md) | Где выполняется код, где UI, где БД? |
| L4 | [Ограничения и следующий этап](../04-limitations-and-roadmap.md) | Что пока нельзя обещать? |
| L5 | [Запуск и эксплуатация](../05-runbook.md) | Как показать рабочий сценарий? |
| L6 | [Черновик KZ-контролей](../../controls/controls_kz.json) | Почему нормативное сопоставление пока draft? |

Для текущей демонстрации используем [описание ловушек](../../lab/security-demo/README.md) и `reports/controlled-demo/demo-verification.json`: pipeline #39, 26 выполненных ожиданий и один отдельно зафиксированный диагностический пропуск. Старые измерения тестов не складываем с новыми. Полный OWASP Benchmark показан как исторический baseline.

## Внешние первоисточники

| Код | Что читать | Что понять и уметь объяснить |
| --- | --- | --- |
| R1 | [OpenGrep](https://www.opengrep.dev/) и [исходный код](https://github.com/opengrep/opengrep) | Назначение SAST-движка. Возможности сайта не равны включённым флагам нашей версии: у нас 2.0.0 intrafile, interfile отключён. |
| R2 | [Trivy: filesystem](https://trivy.dev/docs/latest/target/filesystem/) | Как он читает доступные сведения о пакетах. Наш запуск `fs --scanners vuln` не включает все возможности Trivy. |
| R3 | [Gitleaks README](https://github.com/gitleaks/gitleaks) | Различие `dir` и анализа Git-истории, правила, редактирование значений, allow-комментарии. |
| R4 | [DefectDojo: импорт](https://docs.defectdojo.com/import_data/import_scan_files/) | Кто отправляет отчёт, что хранит сервер, чем импорт отличается от сканирования. Читать разделы Open Source, не обещать функции Pro. |
| R5 | [GitLab pipelines](https://docs.gitlab.com/ci/pipelines/) | Pipeline, stage, job, Runner. Конфигурация задаёт, что и когда выполняется. |
| R6 | [GitLab MR pipelines](https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/) | Событие MR, правила запуска и проверяемый commit. |
| R7 | [GitLab scheduled pipelines](https://docs.gitlab.com/ci/pipelines/schedules/) | Cron, часовой пояс и права владельца расписания. |
| R8 | [GitLab resource groups](https://docs.gitlab.com/ci/resource_groups/) и [Runner security](https://docs.gitlab.com/runner/security/) | Зачем сериализация локального стенда и почему shell-runner опасен для недоверенного кода. |
| R9 | [OWASP Benchmark](https://owasp.org/projects/benchmark) | Размеченные случаи, возможности scorecard и границы benchmark. Наша оценка по файлу/CWE не является официальным scorecard. |
| R10 | [CWE-323](https://cwe.mitre.org/data/definitions/323.html) | Почему повторное шифрование с одним nonce опасно и почему один вызов GCM ещё не доказывает эту ошибку. |
| R11 | [Taint analysis: язык правил Semgrep](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview) | Source, sink, sanitizer, propagator. Это источник по синтаксису совместимых правил, не доказательство платных возможностей в OpenGrep. |
| R12 | [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | Параметризация SQL, привязка значений, ограничения проверки идентификаторов. |
| R13 | [Лицензия закреплённых правил](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/LICENSE) и [Semgrep Rules License](https://semgrep.dev/legal/rules-license) | Лицензия движка и правила распространения набора — разные вопросы. Корпоративную применимость проверяют по конкретным условиям. |
| R14 | [Әділет: акт Z1500000418](https://adilet.zan.kz/rus/docs/Z1500000418) | Определить действующую редакцию, предмет регулирования и применимость к системе вместе с ИБ/юристом. |
| R15 | [Әділет: акт Z1300000094](https://adilet.zan.kz/rus/docs/Z1300000094) | Обработка и защита персональных данных. Наличие сканера не подтверждает выполнение всех требований. |
| R16 | [Әділет: акт P1600000832](https://adilet.zan.kz/rus/docs/P1600000832) | Единые требования в области ИКТ и ИБ. Уточнить класс системы и актуальную редакцию. |
| R17 | [OWASP ASVS](https://asvs.owasp.org/) | Структура требований безопасности приложения. Стандарт шире покрытия статического сканера. |

Тексты трёх актов Әділет автоматический браузер вернул только как оболочку с требованием JavaScript. Ссылки доступны, но содержание актуальных редакций в этой подготовке полностью не проверялось. Поэтому материалы не дают юридического заключения и не цитируют непроверенные статьи. Названия/нумерация требований могут меняться.

## Где лежат доказательства в репозитории

- [Историческое сравнение Semgrep и OpenGrep](../archive/semgrep-opengrep-comparison.md).
- [Оценка пяти Java-проектов](../archive/04-results/five-project-java-evaluation.md).
- [Проверка секретов и SCA](../archive/04-results/secrets-and-sca-evaluation.md).
- `reports/pilot-acceptance-20261122/acceptance.json`: сквозная приёмка CI.
- `reports/pilot-gate-20261122/acceptance.json`: DES блокируется, AES/GCM проходит.
- `reports/sast-lifecycle/acceptance.json`: перенос строк, изменение кода, отсутствие/возврат и сбой.
- `reports/noise-java-20261122/summary.json`: измерение GCM до и после.
- `reports/community-regressions/acceptance.json`: текущий целевой регрессионный набор.
- [Тестовые Java-примеры GCM](../../tests/community-regressions/gcm-decrypt/expected.json).

`reports/` — локальные игнорируемые доказательства, они могут отсутствовать в свежем клоне и содержать чувствительные сведения. Для публичной защиты достаточно агрегатов и искусственных примеров. Полные отчёты и исходники сторонних приложений не публикуйте автоматически.
