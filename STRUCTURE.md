# Где что находится в SecureCode

Основной код теперь в **`securecode/`**. Папка `scripts/` содержит совместимые точки входа для прежних команд. Исправления вносятся в `securecode/`, а не в эти обёртки.

Это модульный инструмент с разделением по предметным областям, близким к bounded contexts DDD. Полноценная модель DDD с агрегатами, отдельными репозиториями и событиями здесь пока не нужна: перенос файлов не делает бизнес-логику новой.

## Рабочая карта

```text
securecode/                     ОСНОВНАЯ РЕАЛИЗАЦИЯ
├── application/                Сценарии: CI scan, публикация, оценка приложения
├── scanning/                   Запуск сканеров, снимок исходников, scope, покрытие
├── findings/                   Нормализация, наблюдения, случаи, рекомендации
├── gate/                       Решение о пропуске CI и допустимые исключения
├── rules/                      Community: установка, проверка целостности, patches
├── reporting/                  Markdown/JSON, оценка проекта, валидация отчётов
├── integrations/defectdojo/     API-клиент, импорт, выгрузка, настройка Dojo
├── quality/                    Self-tests и оценка качества обнаружения
├── delivery/                   Сборка и проверка переносимого release bundle
└── shared/                     Только общие технические функции: пути репозитория

config/                         Профили, закреплённые версии, политики конфигурации
rules/                          Карта правил и баз сканеров, локальные Community rules
controls/                       Матрица требований КЗ, не юридический сертификат
analyzers/java/                 Дополнительный Java-анализатор
ci/                             Шаблоны подключения GitLab/GitHub
infra/defectdojo/                Compose, настройки, собственные Django views/templates
lab/                            Локальное окружение GitLab и исторические тестовые фрагменты
examples/                       Минимальные примеры входных проектов
scripts/                        Стабильные старые команды; логики здесь больше нет
tests/                         Регрессии, безопасные/опасные fixtures, live checks
docs/                          Документация, исследования, материалы защиты
reports/                       Локальные результаты и cache, не поставка продукта
source/                        Чужие репозитории для анализа, не исходники SecureCode
```

## Как проходит проверка

```mermaid
flowchart LR
    A[application: сценарий CI] --> B[scanning: снимок и сканеры]
    B --> C[findings: нормализация и случаи]
    C --> D[reporting: понятный отчёт]
    C --> E[gate: решение CI]
    D --> F[integrations: импорт Dojo]
    F --> G[infra/defectdojo/ui: интерфейс разбора]
    R[rules: проверенный набор] --> B
```

Этот рисунок показывает назначение модулей. Жёсткой автоматической проверки всех архитектурных границ пока нет; существующие вызовы CLI между сценариями сохранены.

## Как найти нужную задачу

| Хочу изменить | Где искать |
|---|---|
| Как запускаются OpenGrep/Trivy/Gitleaks | `securecode/scanning/run_scan.py` |
| Что попадает в снимок и scope | `scanning/source_snapshot.py`, `scanning/sast_scope.py` |
| Проверку полноты зависимостей | `scanning/dependency_coverage.py` |
| Формат сигналов и рекомендации | `findings/normalize_results.py`, `findings/finding_guidance.py` |
| Связь запуска, случая и решения | `findings/sast_lifecycle.py` и `infra/defectdojo/ui/securecode_ui/` |
| Условия блокировки merge | `gate/ci_gate.py`, `gate/gate_exceptions.py`, `config/` |
| Наборы и поправки Community | `rules/community_rules.py`, `rules/community_patches.py`, `config/community-rules.lock.json` |
| Текст отчёта | `reporting/render_report.py` |
| Импорт и API Dojo | `integrations/defectdojo/dojo_import.py`, `dojo_client.py` |
| Кнопки, страницы, стили Dojo | `infra/defectdojo/ui/`; это отдельное Django-окружение |
| Файлы правил OpenGrep, база Trivy и правила Gitleaks | [Правила и базы сканеров](rules/README.md) |
| Деплой на сервер | `docs/07-server-deployment.md` |
| Запуск GitLab/Runner | `lab/local-gitlab/README.md` |
| Проверку результатов правил | `quality/`, `tests/`, `docs/archive/benchmarks/` |

Пути в таблице после первой строки, если не указано другое, находятся внутри `securecode/`.

## Команды

Из корня репозитория доступны новые понятные команды:

```bash
python3 -m securecode --help
python3 -m securecode setup-engine
python3 -m securecode setup-rules
python3 -m securecode gate --help
SOURCE_DIR="/путь/к/приложению" python3 -m securecode scan
```

Прежние команды продолжают работать:

```bash
SOURCE_DIR="/путь/к/приложению" bash scripts/scan.sh
python3 scripts/ci_scan.py --help
python3 scripts/dojo_import.py --help
```

Не копируйте только `scripts/` на другую машину: это теперь входы в пакет `securecode/`. Для CI используйте checkout всего репозитория или `python3 -m securecode release --output /tmp/securecode.tar.gz`. Release включает новый пакет и исключает `.state`, чужие source, сырые reports, установленные Community rules и кэши. Установка правил выполняется отдельно как раньше.

## Что читать и что не считать рабочим кодом

- Начать с [README](README.md) и пяти документов в `docs/`.
- [Правила и базы сканеров](rules/README.md) — где смотреть правила, версии и кэш.
- `docs/archive/` — исторические доказательства и прежние решения. Это не актуальная инструкция запуска.
- `docs/defense/` — презентация и материалы выступления.
- `reports/` и `source/` не входят в Git и релиз. Отчёты могут быть нужны для проверки выводов; не удалять их вместе с cache.
- `lab/local-gitlab/.state/` и `infra/defectdojo/.state/` — локальные данные/доступы окружения. Их удаление не является уборкой исходников.

## Правила дальнейшей разработки

1. Логика добавляется в соответствующую предметную область `securecode/`.
2. Внутренние импорты используют `securecode.<область>`, не `scripts` и не изменение `sys.path`.
3. Корень ресурсов берётся из `securecode.shared.paths.repository_root()`, а не из глубины текущего файла.
4. Обёртки `scripts/` нужны для совместимости. Новая функция не должна получать ещё одну копию реализации там.
5. Тесты запускаются `python3 -m unittest discover -s tests`. Live checks отдельно требуют поднятого окружения.
6. Изменение структуры поставки проверяется release-тестом и запуском CLI вне рабочего каталога.
