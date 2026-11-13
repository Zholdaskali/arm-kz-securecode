# Аудит и план развития SecureCode

Дата: 13.11.2026, Asia/Almaty. База аудита: commit `16a7483`,
ветка `feat/github-actions-ci`, чистое рабочее дерево до изменений.
Основание: новое задание на развитие платформы и KZ Compliance Engine.
Документ разделяет проверенный код, планируемые компоненты и критерии приёмки.

## 1. Текущая структура

```text
compose.yaml                    Semgrep, Trivy, Gitleaks и кеш Trivy
scripts/
  source_snapshot.py            ограниченный приватный снимок исходников
  run_scan.py, scan.sh           параллельный запуск и жизненный цикл контейнеров
  language_profiles.py          определение языков по расширениям
  validate_reports.py           проверка исходных форматов и покрытия
  render_report.py, ci_gate.py   Markdown и политики CI
  check_application.py          проверка чистого checkout конкретного SHA
  context_java.py               ограниченный анализ Java AST без сборки
  controls_report.py            черновая нормативная трассировка
  dojo_client/import/report.py  API DefectDojo, reimport, центральный HTML/JSON
  setup_dojo.py                 подготовка локального DefectDojo
rules/                          36 локальных правил и каталог рекомендаций
controls/controls_kz.json        draft: 7 нормативных источников, 8 процедур
config/projects.json            реестр двух синтетических пилотов
infra/defectdojo/compose.yaml    DefectDojo, его PostgreSQL, Valkey и workers
ci/, .github/workflows/          адаптеры GitLab/GitHub и CI самого инструмента
analyzers/java/JavaContext.java  parse-only анализ цепочек Java
examples/                       Java, Python, JS/TS
lab/local-gitlab/                локальный GitLab/Runner и лабораторный Django
tests/                         unit, правила, положительные/чистые fixtures,
                                live_dojo_acceptance.py
docs/                          архитектура, ограничения, запуск, приёмка
```

`reports/`, исходники приложений в `source/` и приватные `.state/` исключены
из Git. Наличие PostgreSQL внутри DefectDojo не означает наличие базы SecureCode.
Собственного REST API сейчас нет.

## 2. Что реализовано и чем подтверждено

| Компонент | Фактическая возможность | Доказательство / граница |
| --- | --- | --- |
| Приём исходников | Локальный каталог, для assessment — чистый Git checkout и полный SHA | `check_application.py`, preflight-тесты; загрузки архивов/произвольного клонирования API нет |
| Детектор | Java/Python/JS/TS по расширениям, смешанные проекты | `language_profiles.py`; не определяет Spring/Django/React или полноту графа зависимостей |
| Оркестратор | Fast/full, параллельный запуск, таймауты, независимые статусы и очистка | `run_scan.py`, тесты сбоев/барьеров, реальные самопроверки |
| Контейнеры | Digest образов, read-only source/rootfs, без Docker socket/capabilities у сканеров, лимиты CPU/RAM/PID | Корневой Compose, 2 CPU/2 GiB/256 PID; Trivy имеет сеть для базы/зависимостей |
| Снимок | 2 GiB, 100000 элементов, 120 секунд по умолчанию, глубина 128, без `.git`/symlink | `source_snapshot.py`; deadline кооперативный, нужен внешний timeout runner |
| Security | Semgrep CE 1.184.0, Trivy 0.69.3 SCA, Gitleaks 8.30.0 | Закреплены digest; Trivy misconfiguration/SBOM сейчас не включены |
| Правила | 20 Java + 8 Python + 8 JS/TS | Контрольные примеры, а не полное покрытие безопасности приложений |
| Java context | Некоторые цепочки guard → service → repository | JDK 21 AST, не SpotBugs, не компиляция и не доказательство отсутствия IDOR |
| Отчёты | Предположения и рекомендации Markdown, run.json, gate, controls, центральный HTML/JSON | Нет единого независимого finding-контракта для всех будущих адаптеров |
| DefectDojo | Product/Engagement/Test, native import/reimport, ID, дедупликация, история N/C/R, ошибки API | Два локальных пилота: по 11 находок, повтор без новых ID, исправление и повторное открытие; неполный скан не закрывает находки |
| CI | GitLab/GitHub, MR fast, main/schedule/tag full | GitHub CI для `16a7483`: 8/8; локальные GitLab full/MR проверены ранее, целевой Linux publisher ещё не принят |
| Контроли РК | Кандидаты источников, procedures/rules/pointers/hash, разделение технической и правовой оценки | JSON draft; нет утверждённых пунктов, применимости и пятистатусного движка |

Повторная проверка перед изменениями: **69 unit-тестов прошли**, оба Compose
валидны, пять основных сервисов DefectDojo запущены. Живая самопроверка выполнена
только на локальных синтетических проектах: все 6 сценариев и все языковые регрессии прошли. Протоколы предыдущего приёмочного
цикла сохранены в приватном `reports/dojo-acceptance-1794568498/`.

## 3. Чего не хватает по новому заданию

- FastAPI, аутентификация/авторизация SecureCode, маршруты из задания, очередь
  заданий с восстановлением после перезапуска и API-идемпотентность.
- Собственная PostgreSQL-схема и миграции всех 12 перечисленных сущностей.
- Полноценный Technology Detector: build manifests, frameworks, версии/уверенность.
- SpotBugs + Find Security Bugs, Checkstyle, PMD и безопасный отдельный build-профиль.
  Нет фикстур ошибок качества и проверки собранного Java-проекта.
- Единый нормализованный формат для Security/Quality и его версии/валидатор.
- Отдельный KZ Compliance Engine: YAML, many-to-many матрица, критерии достаточности,
  применимость, все пять статусов, решения эксперта и неизменяемая история Evidence.
- Собственный Dashboard с разделами Projects/Scans/Security/Quality/Compliance/
  Evidence/Reports/Settings; существующий интерфейс — штатный DefectDojo.
- SARIF/PDF/Excel, если появится конкретный сценарий экспорта. Сейчас есть Markdown/HTML/JSON.
- MR baseline-сравнение, точная фиксация базы Trivy, полностью автономный update/mirror,
  backup/restore, retention, эксплуатационные роли, независимая приёмка на целевом Linux.

Нужно исправить расхождения README с кодом: устаревшие числа регрессий и заявление
об отсутствии лимитов snapshot. Исторические протоколы в docs не следует считать
текущими результатами проверки.

## 4. Предлагаемая архитектура

Сохранить рабочие сканеры, их изоляцию, CI, native DefectDojo adapters и draft-матрицу.
Развивать модульный Python backend; перенос на Go и набор микросервисов сейчас
не обоснованы измерениями. Первым общим интерфейсом становится версионируемый
JSON результатов, затем доменная модель и REST API.

```text
CI / доверенный локальный checkout
          ↓
существующие snapshot → language detector → orchestrator → scanner containers
          ↓                                      ↓
 приватные исходные отчёты                 Java build только opt-in
          ↓
 Normalizer → нормализованные Security / Quality результаты
          ├→ native imports → DefectDojo (triage и жизненный цикл находок)
          └→ SecureCode DB + Evidence → Compliance Engine → REST / просмотр / отчёт

FastAPI → проверка пользователя/прав → projects/scans в PostgreSQL
                   ↑                         ↓
             чтение результатов      отдельный доверенный worker
```

**Граница привилегий:** FastAPI не получает Docker socket, shell-команду, путь
или Docker image из запроса. API принимает зарегистрированный project ID и
проверенный commit, worker выбирает источник из административного allowlist.
Первый API-пилот ограничен доверенными локальными учебными проектами.
Существующий host worker можно сохранить до отдельной приёмки изолированного
worker-сервиса. Не выдавать привилегии Docker HTTP-процессу.

**Задания:** хранить queued/running/completed/failed/timed_out в БД, использовать
транзакционное получение задания и lease/heartbeat. Выполнять сканирование вне
HTTP request. Не добавлять отдельный Redis/Celery только для первой очереди.
Идемпотентный ключ запуска учитывает project, SHA, профиль, версии правил и
явный request key; повторный ручной запуск после обновления базы должен быть возможен.

**Источники истины:** PostgreSQL SecureCode хранит проекты, запуски, нормализованные
результаты, оценки, evidence, аудит и внешние ID. DefectDojo остаётся владельцем
ручного triage/статусов находок. Таблица findings SecureCode — индекс/снимок с
отметкой синхронизации, а не второй независимый механизм закрытия риска.
Не мигрировать и не изменять таблицы самой DefectDojo.

**Хранилище доказательств:** приватные immutable-per-run артефакты, SHA-256,
JSON Pointer, ограниченный срок хранения. Хеш обнаруживает изменение, но не
подтверждает доверенное происхождение сам по себе. Решение эксперта добавляется
новой записью с пользователем/временем/обоснованием, а не правкой прошлой оценки.

**KZ Compliance:** YAML содержит внутренний контроль, метод и критерии. Нормативный
реестр хранится отдельно: источник, пункт, редакция, effective dates, объект и
verified status. M:N таблицы связывают требования, контроли, scanner rules и evidence.
Текущий JSON draft сохраняется до проверенной миграции с историей.

- `PASS`: выполнены критерии конкретного контроля и достаточны доказательства;
  это не общий вывод о соответствии закону.
- `FAIL`: нарушен проверяемый критерий; неподтверждённая scanner-находка сначала
  требует review, если политика требует именно подтверждённую проблему.
- `NEEDS_REVIEW`: нужна применимость/интерпретация/решение специалиста.
- `INSUFFICIENT_DATA`: нет обязательного артефакта, неполное покрытие, ошибка/таймаут.
- `NOT_APPLICABLE`: есть утверждённое обоснование применимости для объекта/версии.

Проверенный запуск без находок не равен full coverage: исключения, неподдержанные
языки, неполные manifests и ручные проверки учитываются отдельно.

**Java:** Checkstyle — стиль, PMD — поддерживаемость/исходники, SpotBugs — ошибки
в bytecode, Find Security Bugs — security-плагин SpotBugs. Запускать SpotBugs один
раз с плагином; не дублировать два идентичных прохода. Хранить quality отдельно
от security. Для SpotBugs нужны собранные классы; отсутствие сборки — `not_checked`,
не PASS. Начать с собственного доверенного Java fixture, без выполнения произвольных
Maven/Gradle scripts загруженного приложения. Официальные источники:
[SpotBugs CLI](https://spotbugs.readthedocs.io/en/stable/running.html),
[Find Security Bugs](https://find-sec-bugs.github.io/).

Новые FastAPI/SQLAlchemy/Alembic зависимости закреплять и устанавливать в образе
сервиса, миграции проверять на отдельной пустой БД и на upgrade сохранённого snapshot.
[Концепции развёртывания FastAPI](https://fastapi.tiangolo.com/deployment/concepts/).
Полностью изолированная сеть потребует локальных registry/Maven mirrors и offline
баз; отсутствие обязательного SaaS ещё не означает работу без интернета.

### Собственная БД и REST: границы следующего этапа

| Сущности | Содержание и связи |
| --- | --- |
| `projects`, `scans` | Реестр/allowlist источников; SHA, профиль, версии, состояние/lease/idempotency key запуска |
| `scanner_results`, `findings` | Статус/coverage и ссылки на raw, нормализованные security/quality записи, native Dojo IDs |
| `regulations`, `requirements` | Документ/источник/редакция и отдельное требование с пунктом, действием, применимостью и юридической верификацией |
| `controls`, `requirement_control_map`, `scanner_rule_map` | Версионируемый контроль, M:N связи требований и правил/методов проверки |
| `control_evaluations`, `evidence`, `audit_log` | Оценка на конкретном scan/версии контроля, артефакты/hash/pointer, решения и неизменяемые события |

Миграции — собственная база/роль SecureCode. Новые auth/membership сущности при
необходимости дополняют эту модель; пароль/токен никогда не попадают в audit payload.

| Маршрут будущего API | Назначение и обязательная граница |
| --- | --- |
| `POST /api/projects`, `GET /api/projects` | Регистрация администратором и просмотр разрешённых проектов; путь источника задаётся административно |
| `POST /api/projects/{id}/scans` | Проверка доступа, профиль из allowlist, SHA и idempotency key; возвращает queued job, не запускает shell из тела запроса |
| `GET /api/scans/{id}` | Статусы/метрики/coverage без raw логов и чужих проектов |
| `GET /api/projects/{id}/findings` | Пагинированный индекс, ссылка на DefectDojo и время последней синхронизации |
| `GET /api/compliance/controls` | Версии demo/internal controls, source/verified status |
| `POST /api/compliance/evaluate` | Расчёт по сохранённому scan/evidence; не принимает готовый PASS из запроса |
| `GET /api/compliance/projects/{id}` | Последние оценки с обоснованиями и ограничениями |
| `GET /api/compliance/evidence/{id}` | Проверка прав, hashes/metadata и контролируемая выдача допустимого артефакта; нет произвольного чтения пути |

Все маршруты требуют аутентификации и проверки принадлежности проекту.
Административная конфигурация источника и решение специалиста — разные полномочия.
Эти маршруты запланированы; в текущем CLI-репозитории они не существуют.

## 5. Файлы: первый этап и дальнейшие изменения

Первый небольшой этап, без изменения архитектуры запуска:

| Путь | Изменение |
| --- | --- |
| `scripts/normalize_results.py` | Независимый CLI/функция: три native JSON → единый безопасный JSON v1 |
| `tests/test_normalize_results.py` | Контракты, сбои/fast, неизменность оригиналов, redaction, стабильные ID |
| `docs/normalized-results.md` | Версионируемый контракт, severity mapping, доказательства и ограничения |
| `docs/development-audit.md` | Этот аудит и поэтапная приёмка |
| `README.md`, `docs/README.md` | Команды/ссылки, устранение найденных расхождений документации |

План следующих этапов; это ещё **не существующие** компоненты:

| Группа файлов | Назначение |
| --- | --- |
| `securecode/detection/`, `tests/test_technology_detector.py` | Manifests/frameworks и проверенная политика выбора инструментов |
| `infra/java-analysis/Dockerfile`, `config/java/`, `scripts/analyze_java.py`, `tests/fixtures/java-quality/`, `tests/test_java_analysis.py` | Закреплённые Java tools и opt-in собранный fixture |
| `securecode/domain/`, `securecode/db/`, `migrations/`, `alembic.ini` | Модели, репозитории и миграции PostgreSQL |
| `securecode/api/`, `securecode/worker/`, `infra/api/Dockerfile`, `compose.platform.yaml` | REST, контроль доступа, durable jobs, lifecycle; scanner Compose сохраняется |
| `securecode/compliance/`, `controls/demo/*.yaml`, `regulations/`, `tests/test_compliance_*.py` | Отдельный engine, YAML, применимость и все статусы |
| `securecode/evidence/`, `tests/test_evidence_*.py` | Hash/pointer, версии, решения и append-only audit |
| `securecode/integrations/`, существующие `scripts/dojo_*.py` | Обёртки рабочих native adapters, внешние ID, идемпотентность и синхронизация |
| `securecode/web/`, `tests/test_api_*.py`, `tests/test_platform_acceptance.py` | Просмотр разделов и сквозная приёмка |

Не создавать весь каркас заранее. Пути уточняются при конкретном этапе;
работающий код переносить только при наличии теста совместимости.

## 6. Этапы с приоритетами и критериями выхода

| Приоритет / этап | Работа | Условие завершения |
| --- | --- | --- |
| P0 — аудит | Проверить текущее поведение и зафиксировать границы | 69 существующих tests, Compose, живая самопроверка, этот план |
| P1 — общий контракт | Normalizer v1 трёх сканеров как независимый адаптер | Проверены healthy/clean/fast/error, стабильность ID, raw hashes, redaction; прежние 69 tests проходят |
| P1 — Java | Docker-only Checkstyle, PMD, SpotBugs+FSB и доверенный build fixture | Ловушки security/quality и чистые отрицательные примеры, ошибки/таймауты, версии и coverage; нет глобальной установки |
| P1 — нормализация Java | Добавить новые адаптеры к тому же контракту | Ошибки quality не выдаются за security и не теряются оригиналы |
| P1 — DB/API/worker | Миграции, аутентификация, projects/scans, очередь/lease и read APIs | Перезапуск не теряет задания; idempotency; нет shell/path/Docker injection; тесты PostgreSQL |
| P1 — DefectDojo | Переиспользовать native reimport, внешние ID и sync после новых scanners | Повторный запрос/скан не создаёт лишние активные findings; отрицательный доступ |
| P1 — compliance/evidence | YAML demos, M:N модель, критерии достаточности, решения и audit | Все пять статусов с положительными/отрицательными примерами, нет автоматического legal PASS |
| P2 — интерфейс | Простой просмотр девяти разделов; REST/OpenAPI доступен раньше UI | Пользователь видит причину статуса, источник, evidence и историю |
| P2 — эксплуатация | Retention, TLS, roles, backup/restore, offline mirrors по требованиям | Восстановление и запуск независимым разработчиком на целевой площадке |
| После MVP | Ruff/ESLint, SARIF/PDF/Excel, Syft/Checkov/ZAP по сценарию | Измерена польза и дублирование; DAST только разрешённый локальный стенд |

## 7. Риски и решения

| Риск | Решение / ограничение |
| --- | --- |
| Сборка выполняет недоверенный код | Opt-in только доверенные учебные сборки; никаких произвольных build scripts из API |
| Docker daemon даёт высокие права | API без socket; доверенный выделенный worker; scanner containers без socket |
| Ошибка одного инструмента маскирует проверку | Статусы и evidence отдельно, отсутствие результата не превращается в пустой успех |
| Два конкурирующих реестра | Triage — DefectDojo, оценки/evidence/jobs — SecureCode; хранить native ID и sync timestamp |
| Ложный PASS / выдуманный пункт | Достаточность evidence и юридическая верификация раздельно; применимость утверждает специалист |
| Неполное покрытие | Detector не доказывает coverage; явно фиксировать исключения, языки, compilation status и data gaps |
| Несопоставимые повторные проверки | Учёт SHA, digest rules/tools, области; отдельная база при изменении покрытия |
| Большие проекты / ресурсы ноутбука | Ограниченные снимки, очереди, пагинация; 32 MiB предел native Dojo import сейчас, большие отчёты требуют отдельной стратегии |
| Утечки | Allowlist полей в общих отчётах, без Secret/Match/code/произвольных описаний; raw остаются приватными |
| Несогласованный scope | Первым шагом только контракт; API/БД/Java build и Dashboard выполняются отдельными проверяемыми этапами |

## 8. Команды локальной проверки

Из корня `Projects/afm-kz-securecode`:

```bash
python3 -m unittest discover -s tests -v
bash -n scripts/scan.sh scripts/validate-reports.sh
docker compose config --quiet
docker compose -f infra/defectdojo/compose.yaml config --quiet
python3 scripts/self_test.py
python3 scripts/test_rules.py
```

Приёмка центрального цикла, создающая только новые синтетические репозитории:

```bash
python3 tests/live_dojo_acceptance.py
```

Новый нормализатор после реализации первого небольшого этапа:

```bash
python3 scripts/normalize_results.py \
  --reports reports/dojo-acceptance-1794568498/java-reappeared \
  --project java-pilot \
  --output reports/normalized-java-audit.json
```

Новый output обязателен; неполный набор возвращает код 2 и сохраняет доступные
здоровые результаты с отдельными статусами. Оригиналы не перезаписываются.
Эта команда не запускает приложение, сканеры, сеть или импорт в DefectDojo.

## 9. Выполненный первый небольшой этап

Добавлен независимый `scripts/normalize_results.py`, контракт v1 и 11 тестов.
Подтверждены normal/clean/fast/error/timeout, nullable fixed version, redaction,
стабильные fingerprints, сохранение здоровых результатов и исходных байтов.
При запуске на реальных сохранённых отчётах двух локальных пилотов получено
по 11 нормализованных записей, со статусом complete и отдельными native hashes.
Для каждой из 22 записей независимо проверены native SHA-256 и JSON Pointer.
Полный набор после изменения: **80 тестов прошли** (69 существующих + 11 новых).
Это обработка локальных доказательств, новых проверок сторонних систем не было.

Живая самопроверка текущей базы: все 6 сценариев сканеров и 96 положительных /
62 отрицательных примера правил прошли. README приведён в соответствие этим
числам и уже существующим лимитам snapshot.

API, собственная БД, Java Quality и пятистатусный Compliance Engine не создавались.
Следующий этап плана — Docker-only Java Analysis на доверенном собранном fixture.
