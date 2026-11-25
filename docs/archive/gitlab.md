# Подключение любого проекта Java/Python/JS/TS к GitLab CI

SecureCode — внешний инструмент. Этот файл описывает pipeline **приложения**,
а не тестирование самого SecureCode. Конкретный репозиторий приложения не нужен
для разработки адаптера: CI автоматически предоставляет checkout через CI_PROJECT_DIR.
Поддерживаются Java, Python и JavaScript/TypeScript. auto определяет языки;
SECURECODE_LANGUAGE_PROFILE позволяет выбрать один профиль. [Покрытие и ограничения](language-profiles.md).
SECURECODE_SAST_SCOPE_FILE задаёт явную JSON-конфигурацию путей только для Semgrep.
Причины и фактические исключения сохраняются в отчётах; Trivy/Gitleaks получают
полный снимок. [Формат и пример подключения](coverage-and-sast-scope.md).

## Быстрое подключение

1. Возьмите [ci/gitlab/application.gitlab-ci.yml](../../ci/gitlab/application.gitlab-ci.yml)
   и перенесите его содержимое в .gitlab-ci.yml **приложения**. Если pipeline уже
   существует, добавьте include, job securecode и нужные правила, сохранив свои jobs/stages.
2. Замените COMMIT_SHA в remote include и SECURECODE_REF на один и тот же полный
   40-символьный SHA проверенного commit SecureCode. Код инструмента всегда берётся
   из этого commit, а исходники — из текущего checkout приложения.
3. Для монорепозитория задайте SECURECODE_SOURCE_PATH, например backend.
4. Зарегистрируйте выделенный одноразовый **shell runner** с тегом securecode:
   Linux, Python 3.9+, Git, Docker Engine, Compose v2 и доступ пользователя runner к Docker.
   Пути checkout и /tmp должны быть доступны локальному Docker daemon. Docker executor
   с удалённым daemon/DinD этим шаблоном не настраивается. Privileged DinD не нужен.
5. Для GitLab с поддержкой artifacts:access=developer (17.10+) артефакты ограничены
   ролью Developer. Для старой версии адаптируйте этот ключ по документации своего GitLab.

Шаблон скачивает доверенный SecureCode в отдельную временную папку, запускает
его на CI_PROJECT_DIR, копирует review.md/run.json/gate.md и controls-kz.md/json в
.securecode-reports и удаляет временную папку. Приложение не собирается и не исполняется.
Используйте чистый checkout: не загружайте в него результаты старых сканирований.
Шаблон не перезаписывает конфигурацию приложения и не требует секретов для публичного
репозитория SecureCode. В закрытом контуре зеркалируйте закреплённый код и образы
на разрешённые источники; не помещайте токены в URL и YAML.

## Что и когда проверяется

| Событие | Исходники |
| --- | --- |
| Создание/обновление MR | Текущий commit MR: fast, Semgrep + Gitleaks |
| Push/merge в default branch | Актуальный commit основной ветки: full, все три сканера |
| Ночной Pipeline schedule | Актуальный default branch на момент запуска: full |
| Ручной web pipeline / tag pipeline | Выбранный ref: full |

Обычный MR pipeline проверяет source branch. Если доступен и включён **merged results
pipeline**, GitLab предоставит результат предполагаемого слияния. Это разные режимы;
шаблон сам не включает платные функции GitLab и не требует их для базовой работы.
Ночью выполняется полный анализ, включая новые CVE базы Trivy для старых зависимостей.

## Ночной запуск

В приложении откройте Build/CI/CD → Pipeline schedules → New schedule:

- Cron: `17 3 * * *`.
- Timezone: `Asia/Almaty`.
- Target branch: основная ветка приложения (обычно main).
- Включите расписание. Его владелец должен иметь доступ к ветке и runner.

Расписание создаётся в GitLab UI/API, а не самим .gitlab-ci.yml. Установка шаблона
в SecureCode не включает расписание во всех будущих приложениях автоматически.

## Обязательность до main и связь с deploy

В приложении:

- Защитите основную ветку и ограничьте прямые push.
- Включите **Pipelines must succeed** для слияния MR.
- Не задавайте allow_failure: true для securecode.
- Если deploy использует needs, добавьте securecode наряду с тестами приложения.
- Защитите изменения CI-конфигурации и политики от обхода автором проверяемого MR.

Стартовый SECURECODE_GATE_MODE=report блокирует технические сбои, но не находки.
После разбора шума можно выбрать high или strict. Это пороги ручного разбора,
а не утверждение, что каждое срабатывание — подтверждённая уязвимость.
Политика high: Semgrep ERROR, Trivy HIGH/CRITICAL, любые секреты. Наши текущие
локальные SAST-правила — WARNING/INFO; для их блокировки нужен strict или будущая
отдельно откалиброванная политика.

## Результаты и безопасность

Artifacts job securecode: Markdown с местами для проверки, манифест конкретного
commit/snapshot, результат политики и черновая нормативная трассировка. Срок хранения 7 дней. Исходники, snapshot,
сырые JSON сканеров и логи не загружаются. Отчёты всё равно конфиденциальны.
Сканеры не получают Docker socket, GitLab-токены или права развёртывания; сам shell
runner с доступом к Docker должен быть изолирован и предназначен для CI. Не давайте
fork/MR доступ к постоянному runner с production-секретами или внутренней сетью.

Ночной Markdown — автоматический SAST/SCA/secret-анализ. Он не заменяет полное
человеческое ревью бизнес-логики. AI API, автоматические комментарии/письма и
самостоятельное исправление/слияние кода не подключаются.

GitLab-шаблон проверен на YAML/синтаксис shell; его точный script выполнен на двух
временных проектах (full/report и fast/high) с настоящими сканерами.
Лабораторный job прошёл на локальном GitLab CE 19.5.5 (Mac ARM64): full на main
и fast в MR, с проверкой ожидаемых ловушек и артефактов.
[Стенд и ограничения](../../lab/local-gitlab/validation.md).
Переносимый шаблон выше пока не запускался на отдельном Linux GitLab runner;
GitHub Actions на Linux
подтвердил работу того же scanner runner, прав файлов и реальных сканеров.

Источники: [MR pipelines](https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/),
[правила pipeline](https://docs.gitlab.com/ci/yaml/workflow/),
[расписания](https://docs.gitlab.com/ci/pipelines/schedules/),
[справочник YAML](https://docs.gitlab.com/ci/yaml/).

Профиль можно проверить локально: `SCAN_PROFILE=fast bash scripts/scan.sh`.
Fast проверяет весь снимок поддерживаемого кода, а не только diff-строки; сравнение
новых находок с main пока не реализовано. Для релиза предусмотрен tag pipeline full.

SECURECODE_LANGUAGE_PROFILE=auto выбирает все обнаруженные поддерживаемые языки.
Возможные явные значения: java, python, javascript, typescript (алиас JS/TS).
Примеры в examples/python-demo и examples/javascript-demo — учебные, не сервисы.
