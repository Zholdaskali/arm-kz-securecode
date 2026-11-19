# АФМ КЗ SecureCode — локальный MVP

[Отчёт о реализации](docs/mvp-report.md) · [Документация](docs/README.md) · [Аудит и план развития](docs/development-audit.md)

Текущий переход: [понятный отчёт](docs/04-results/opengrep-migration.md). [Документация по папкам](docs/README.md).

On-premise-инструмент проверки исходников: OpenGrep 2.0.0, intrafile (SAST), Trivy (уязвимости
зависимостей) и Gitleaks (секреты) в отдельных Docker-контейнерах. Поддержаны Java,
Python и JavaScript/TypeScript, включая смешанные репозитории.
Для Java доступен необязательный [SpotBugs + FindSecBugs по готовым классам](docs/java-bytecode.md):
использует артефакты существующей сборки того же commit.
Есть [измеренное сравнение готовых Community Rules](docs/community-java-evaluation.md)
с локальными правилами: более широкое обнаружение сопровождается ростом ложных сигналов.

Основной рабочий сценарий — проверка приложения в GitLab CI/CD: runner получает
checkout конкретного SHA и вызывает SecureCode. Приоритет — качество обнаружения,
покрытие и понятные доказательства. KZ Compliance Engine развивается как Python CLI
в этом же pipeline. GitHub Actions предусмотрен как адаптер и CI инструмента.
DefectDojo подключён: два локальных пилота, повторный импорт и история исправлений проверены.
[Центральный реестр и запуск](docs/defectdojo.md) · [Выполнение ТЗ](docs/tz-acceptance.md).
Экспертное утверждение нормативной матрицы и промышленная приёмка остаются открытыми.
Официальный заказчик не подтверждён; название проекта — рабочее.

Для проверки настоящих GitLab pipeline на ноутбуке есть
[локальный стенд GitLab + Runner + Django с ловушками](lab/local-gitlab/README.md).
Установка для Mac ARM64: `python3 lab/local-gitlab/setup.py`.

## Запуск

Требуются Linux/macOS, Docker Engine/Desktop, Compose v2+, Bash и Python 3.9+.
Пакеты Python, npm и Maven на хосте не устанавливаются; код приложения не исполняется.

```bash
git clone https://github.com/Zholdaskali/arm-kz-securecode.git
cd arm-kz-securecode
python3 scripts/setup_opengrep.py
python3 scripts/setup_community_rules.py
bash scripts/scan.sh
```

По умолчанию проверяется учебный Java-проект. Другой проект:

```bash
SOURCE_DIR=/absolute/path/to/project bash scripts/scan.sh
```

Для отдельной проверки исходников приложения, уже работающего в production:

```bash
python3 scripts/check_application.py --source /path/to/clean-checkout \
  --commit FULL_40_CHARACTER_COMMIT_SHA --output /path/outside/checkout/new-result
```

Команда проверяет точный commit и чистоту checkout, выполняет full-анализ в отдельном
рабочем каталоге и сохраняет новые результаты. Рабочее приложение не запускается
и не изменяется. [Порядок проверки и ограничения](docs/check-existing-application.md).

С JDK 21 можно добавить `--context-java`: отдельный AST-анализатор автоматически
прослеживает ограниченный класс цепочек авторизации между контроллером, сервисом
и репозиторием. [Контекстный анализ и границы покрытия](docs/java-context-analysis.md).

Путь можно задать в `.env`, скопировав `.env.example`. Несуществующий, пустой,
домашний каталог целиком и источник без поддерживаемых исходников отклоняются.

## Языки и режимы

Языковой профиль и состав сканеров — независимые настройки:

| Настройка | Значения |
| --- | --- |
| LANGUAGE_PROFILE | auto (по умолчанию), java, python, javascript, typescript |
| SCAN_PROFILE | full (по умолчанию): OpenGrep + Trivy + Gitleaks; fast: OpenGrep + Gitleaks |
| SCAN_MODE | parallel (по умолчанию), sequential |
| SCAN_TIMEOUT_SECONDS | Таймаут одного сканера: 1–3600, по умолчанию 600 |
| JAVA_BYTECODE_DIR | Необязательный каталог готовых классов, JAR зависимостей и manifest.json |
| FINDSECBUGS_TOOL_ZIP | Закреплённый архив FindSecBugs; нужен при включении проверки байткода |
| SAST_SCOPE_FILE | Необязательный явный JSON include/exclude с причинами; только для OpenGrep |

[Покрытие зависимостей и область SAST](docs/coverage-and-sast-scope.md): отсутствие
Java-целей Trivy показывается как «Не проверено», npm-цели не заменяют Java SCA.
Исключения SAST не убирают файлы из проверок Gitleaks и Trivy.

`auto` выбирает все обнаруженные поддерживаемые языки. Профиль javascript включает
JS/JSX/TS/TSX/MJS/CJS; typescript — его алиас. Python-профиль проверяет `.py`.
Для каждого выбранного языка требуется хотя бы один реально просмотренный файл.
Частичные исключения могут уменьшать покрытие; выбор одного языка в смешанном
проекте явно отражается в Markdown. Остальные языки не объявляются проверенными.

```bash
SOURCE_DIR="$PWD/examples/python-demo" bash scripts/scan.sh
SOURCE_DIR="$PWD/examples/javascript-demo" SCAN_PROFILE=fast bash scripts/scan.sh
SOURCE_DIR=/path/to/monorepo LANGUAGE_PROFILE=auto bash scripts/scan.sh
```

После установки сканирование не требует сетевой загрузки правил. Подключены
**Community Rules: 560 правил в 549 YAML-конфигурациях**, закреплённый upstream
`a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Java без Android, Python и JS/TS;
подключаются security-каталоги выбранных языков. Собственные отдельные Semgrep-наборы удалены. Проверенные внутренние правки
[JWT](docs/community-jwt-overwrite-fix.md) и [SQL](docs/community-sql-constant-ternary-fix.md)
отмечены в lock и YAML.
[Установка, лицензия и границы проверки](docs/community-rules.md).


## Результаты

- `reports/review.md` — предположения с файлом, строкой и рекомендацией проверки.
- `reports/run.json` — источник, commit/dirty-state, хеш снимка/правил, выбранные
  языки, версии/digest образов, статусы, длительности и показатели покрытия.
- `reports/semgrep.json`, `trivy.json`, `gitleaks.json` — исходные отчёты сканеров.
- `reports/runs/<run_id>/` — история результатов конкретных запусков.

В fast Trivy явно помечен как **не запущенный**; trivy.json не подменяется пустым
успешным отчётом. Для анализа зависимостей нужен full. Ноль находок при реальном
анализе допустим; технический сбой или нулевое покрытие выбранного языка дают
ненулевой код и статус неполной проверки.

```bash
bash scripts/validate-reports.sh
python3 scripts/ci_gate.py --mode report
```

Политика CI отделена от технического статуса:

| Политика | Порог блокировки |
| --- | --- |
| report | Только технические ошибки и неполный анализ |
| reviewed | Проверенный Java-список DES/RC4 + Trivy HIGH/CRITICAL, секреты и настроенный FindSecBugs priority 1; требует Java/full |
| high | То же + OpenGrep ERROR, Trivy HIGH/CRITICAL, любой секрет |
| strict | То же + любые находки, включая INFO |

[Для отобранного Java-списка используйте reviewed](docs/java-reviewed-gate.md).
Community severity сохраняется: high блокирует ERROR; WARNING/INFO остаются в отчёте.
Severity инструмента не является подтверждением эксплуатируемости.
Стартовый report нужен для калибровки шума; решение о блокировке — часть политики
проекта. Даже блокирующее срабатывание остаётся предположением для разбора.

## CI/CD для любого приложения

| Платформа | Подключение в репозитории приложения |
| --- | --- |
| GitLab / on-premise | [Шаблон](ci/gitlab/application.gitlab-ci.yml), [инструкция](docs/gitlab.md) |
| GitHub | [Workflow](ci/github/application-security.yml), [инструкция](docs/ci-cd.md) |

Зафиксируйте проверенный commit SHA SecureCode. MR/PR используют fast, основная
ветка, расписание и релизные теги — full. На GitHub расписание задано на 03:17
по Алматы; GitLab Pipeline schedule создаётся в приложении отдельно. Проверяется
актуальный checkout, конкретный репозиторий не зашивается в инструмент.

Для обязательности отдельно включите protected branch и required checks / Pipelines
must succeed. YAML сам по себе не запрещает обход через прямой push.
Артефакты хранятся 7 дней; CI экспортирует review.md/run.json/gate.md и нормативный черновик controls-kz.md/json.
GitLab требует выделенный shell runner с локальным Docker, а не privileged DinD.

Вызов из другого CI:

```bash
python3 scripts/ci_scan.py \
  --project-root /absolute/path/to/checkout \
  --source-path . \
  --output /absolute/path/outside-checkout/reports \
  --language-profile auto --profile full --mode report
```

## Общий формат результатов

Единый формат для сравнения проверок, отчётов и KZ Compliance Engine в CI:

```bash
python3 scripts/normalize_results.py --reports /private/results/scan \
  --project java-pilot --output /private/results/new-normalized.json
```

Формирует версионируемый JSON с findings, статусами, SHA и JSON Pointer evidence.
Оригиналы сохраняются. Ошибка инструмента не превращается в ноль находок;
значения секретов и фрагменты кода не включаются.
[Контракт и ограничения](docs/normalized-results.md).

## Самопроверка

```bash
python3 -m unittest discover -s tests -v
python3 scripts/self_test.py
python3 scripts/test_rules.py
```

`self_test.py` проверяет три сканера на ловушках и чистом проекте, затем все языковые
правила. Сейчас **107 положительных и 72 отрицательных случая**. Пропуски, ложные
срабатывания и неожиданные находки проваливают тест. Учебный код не выполняется,
токен Gitleaks искусственный и нерабочий.

Итоги: `reports/self-test/summary.md`, `reports/rules-coverage.md` и
`reports/{java,python,javascript}-rules/coverage.md`. Это регрессионные примеры,
не независимый benchmark и не реальные пилотные репозитории.

## Изоляция и ограничения

До запуска reports получает права 700; каждому запуску выделяется приватная папка.
Сканеры читают отдельный snapshot через read-only /src. Snapshot находится вне
записываемого report mount, исключает .git и symlink, удаляется после запуска;
его хеш сохраняется. Копирование дерева не является атомарной транзакцией Git —
не редактируйте проект во время подготовки. После аварии могут остаться snapshot/lock.

Все три сканера используют UID/GID пользователя, root FS read-only, /tmp в tmpfs,
без capabilities, privileged, Docker socket и опубликованных портов. Отдельный
trivy-cache-init видит только кеш и использует CHOWN/DAC_OVERRIDE для его владельца;
он не имеет сети и доступа к исходникам/отчётам. Лимиты сканера: 2 CPU, 2 GiB, 256 PID.
Контейнеры имеют уникальные имена и удаляются после завершения/таймаута.

OpenGrep/Gitleaks без сети; SAST запускается без сети. Сеть нужна для загрузки
закреплённых образов и баз Trivy; Maven-разрешение может раскрывать координаты
зависимостей внешнему репозиторию. Внешние AI API не используются. Snapshot ограничен 2 GiB, 100000 элементов, 120 секундами и глубиной 128
по умолчанию. Точный хеш базы Trivy и автоматическое удаление истории ещё
не реализованы.

Gitleaks проверяет текущее дерево файлов, а не Git-историю. Secret/Match скрываются;
Markdown не копирует фрагменты кода и сообщения сканера. Исходные JSON могут содержать
чувствительные метаданные — все отчёты конфиденциальны и исключены из Git.
Публикация совместимых reports/*.json не является единой транзакцией: для импорта
используйте завершённый каталог run_id с status=complete.

Правила и тесты не доказывают отсутствие уязвимостей или юридическое соответствие
требованиям ИБ Республики Казахстан. [Архитектура](docs/architecture.md),
[ревью и исправления](docs/security-review.md), [проверки](docs/verification.md).

## Нормативная трассировка ИБ РК — draft

Добавлена [матрица controls_kz.json](controls/controls_kz.json): 7 источников,
8 технических/ручных процедур. После сканирования создаются controls-kz.md/json.
В них технический результат отделён от нормативной оценки: все привязки пока
требуют эксперта, точные пункты и применимость не утверждены. Нулевые находки
не означают юридическое соответствие. [Источники, ограничения и порядок работы](docs/normative-kz.md).
