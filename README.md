# АФМ КЗ SecureCode

SecureCode проверяет исходники и зависимости приложения в GitLab CI. OpenGrep анализирует код, Gitleaks ищет секреты, Trivy проверяет зависимости по базе известных уязвимостей. GitLab хранит артефакты job, а DefectDojo по желанию хранит историю находок и предоставляет интерфейс. Ниже описан пилот **без ZAP** для существующего GitLab Self-Managed.

[Структура проекта](STRUCTURE.md) · [Где лежат правила и базы сканеров](rules/README.md) · [Деплой на новый Linux-сервер](docs/07-server-deployment.md)

## 1. Выбрать размещение

| Компонент | Размещение для пилота |
| --- | --- |
| GitLab | Использовать существующий сервер и репозиторий тестового приложения. |
| Runner и сканеры | Выделенная Linux VM с Git, Bash, Python 3.9+, Docker Engine и Compose v2. Подключить к одному доверенному проекту. |
| DefectDojo | Можно разместить рядом с тестовым приложением, отдельным Compose-проектом. Для первого прогона достаточно артефактов GitLab. |

Если сервер физически один, выделите runner отдельную VM. Shell job выполняется на runner от имени его пользователя, а доступ к обычному Docker daemon практически равнозначен административному доступу к этому хосту. Теги задают маршрутизацию job. Границу доверия задают отдельный runner, выделенная VM, ограничения сети и доступ к защищённым refs. Не давайте runner доступ к БД приложения, production-учётным данным или Docker API сервера GitLab. [Безопасность GitLab Runner](https://docs.gitlab.com/runner/security/)

Ресурсы зависят от размещения GitLab и Dojo; актуальная рекомендация и ограничения большого прогона приведены в расчёте ниже. Варианты размещения, замеры и основания приведены в [расчёте ресурсов](docs/06-deployment-resources.md).

## 2. Проверить или создать GitLab Runner

1. В **проекте приложения** откройте **Settings → CI/CD → Runners**. Проверьте доступные project, group и instance runners. Наличие runner в списке ещё не гарантирует, что он возьмёт job. Нужны статус **online**, тег `securecode`, активное назначение проекту и разрешение выполнять job на выбранной ветке.
2. На машине существующего runner проверьте сервис и Docker от имени пользователя job. Команды ниже рассчитаны на Linux с systemd и пакетным runner с пользователем `gitlab-runner`. Если runner установлен иначе, выполняйте проверки в его реальном окружении.

   ```bash
   sudo systemctl status gitlab-runner --no-pager
   sudo gitlab-runner list
   sudo gitlab-runner verify
   sudo -u gitlab-runner -H bash -c 'git --version && python3 --version && docker info >/dev/null && docker compose version'
   ```

   `verify` проверяет связь зарегистрированного runner с GitLab. Окончательная проверка — pipeline, который фактически взял этот runner. Вывод `list` оставьте у администратора, поскольку он может содержать данные регистрации.
3. Если подходящего runner нет, установите [GitLab Runner для Linux](https://docs.gitlab.com/runner/install/linux-repository/) на выделенную VM. Подберите версию, совместимую с установленным GitLab. В проекте выберите **New project runner**, задайте тег `securecode`, выключите **Run untagged** и включите **Protected** для пилота на защищённой ветке. Зарегистрируйте runner интерактивно, указав URL вашего GitLab, выданный authentication token (`glrt-…`) и executor `shell`.

   ```bash
   sudo gitlab-runner register
   sudo systemctl enable --now gitlab-runner
   sudo gitlab-runner verify
   ```

   Права на Docker выдавайте только на выделенной VM. При использовании системного Docker это обычно членство пользователя `gitlab-runner` в группе `docker` с перезапуском runner после изменения групп. Для выделенного runner начните с `limit = 1` в его секции `[[runners]]` файла `/etc/gitlab-runner/config.toml`. Установите корпоративный CA в доверенные сертификаты runner и Docker при использовании внутреннего TLS. [Создание runner](https://docs.gitlab.com/ci/runners/runners_scope/) · [Регистрация runner](https://docs.gitlab.com/runner/register/)

## 3. Подключить pipeline приложения

1. Выберите опубликованный, проверенный **полный SHA из 40 символов** в репозитории SecureCode. В [примере CI приложения](ci/gitlab/application.gitlab-ci.yml) замените `COMMIT_SHA` в URL шаблона и в `SECURECODE_REF` одним и тем же SHA. Незакоммиченные локальные правки runner получить не может.
2. Перенесите `include`, `SECURECODE_REF` и job `securecode` в существующий `.gitlab-ci.yml` **репозитория приложения**. Сохраните его текущие `workflow`, `stages` и deploy jobs. Если стадия `test` называется иначе, задайте нужную `stage` в job. Для пилота можно ограничить job ручным запуском pipeline на защищённой основной ветке, переопределив `rules` в job:

   ```yaml
   rules:
     - if: '$CI_PIPELINE_SOURCE == "web" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"'
   ```

3. Проверьте итоговый YAML через CI Lint и выставьте параметры проекта. Оставьте публикацию в Dojo выключенной до первого успешного сканирования. Перед первым `full` заполните кэш Trivy по шагу 5.

| Переменная | Значение для старта |
| --- | --- |
| `SECURECODE_SOURCE_PATH` | `.` или относительный путь к приложению в монорепозитории. |
| `SECURECODE_LANGUAGE_PROFILE` | `auto`. |
| `SECURECODE_SCAN_PROFILE` | `full` для проверки с Trivy. В стандартных правилах шаблона MR использует `fast`, в котором Trivy отсутствует. |
| `SECURECODE_GATE_MODE` | `report`. Находки доступны для разбора. Технический сбой по-прежнему завершает job ошибкой. |
| `SCAN_MODE` | `parallel` для текущего пилота, одна CI job за раз. |

Для текущего пилота оставьте `SECURECODE_JAVA_BYTECODE_DIR` пустой, чтобы запускались только OpenGrep, Trivy и Gitleaks.

4. Запустите pipeline из GitLab на защищённой основной ветке. В job проверьте имя runner и скачайте `.securecode-reports/run.json`, `review.md` и `gate.md`. Для `full` убедитесь, что Trivy завершился успешно и отчёт содержит сведения об ожидаемых зависимостях. Пустой список находок при отсутствии данных о пакетах не подтверждает покрытие.

В текущем [CI-шаблоне](ci/gitlab/securecode.yml) **сервер GitLab** загружает внешний YAML из `raw.githubusercontent.com`, а **runner** отдельно скачивает инструмент с GitHub по SHA и подготавливает OpenGrep, правила и образы. Для закрытой сети зеркалируйте SecureCode во внутренний GitLab, замените remote include на `include:project` с полным SHA и укажите внутренний URL checkout в самом шаблоне. Отдельно перенесите зафиксированные образы, OpenGrep и Community Rules во внутренние источники. Один только перенос CI YAML не делает pipeline офлайн.

## 4. Подключить DefectDojo

На сервере Dojo из проверенной рабочей копии SecureCode:

```bash
python3 scripts/setup_dojo.py
docker compose -f infra/defectdojo/compose.yaml ps -a
curl -fsS -o /dev/null http://127.0.0.1:8088/login
```

Скрипт готовит приватные файлы в `infra/defectdojo/.state/`, запускает Compose и создаёт сервисную учётную запись `securecode-ci`. Первичный пароль администратора хранится в `.state/admin-password`, API-токен в `.state/ci-token`. Передайте значения через хранилище секретов. Для локального просмотра используйте SSH-туннель к `127.0.0.1:8088`. Для отдельного runner поднимите внутренний HTTPS reverse proxy к этому порту, добавьте его DNS-имя в `DD_ALLOWED_HOSTS`, HTTPS-origin в `DD_CSRF_TRUSTED_ORIGINS` и проверьте сертификат с runner. Ограничьте доступ к proxy подсетями пользователей и runner. PostgreSQL и Valkey остаются на внутренней сети Compose. [Конфигурация Dojo](infra/defectdojo/compose.yaml)

Добавьте приложение в [config/projects.json](config/projects.json) **того SHA SecureCode, который будет использовать CI**. Укажите уникальный `id`, имя, URL репозитория, основную ветку, языки, команду и путь к коду. Затем в **Settings → CI/CD → Variables** проекта приложения задайте:

- `SECURECODE_DOJO_PROJECT` — `id` из реестра.
- `SECURECODE_DOJO_URL` — базовый HTTPS URL Dojo, без `/api/v2/`.
- `SECURECODE_DOJO_TOKEN_FILE` — GitLab-переменная типа **File**, со значением API-токена.

Защитите эти переменные (**Protected**), токен также пометьте **Masked**. Скрипт создаёт членство сервисной учётной записи на уровне типа продукта `SecureCode`; проверьте фактические права до добавления других проектов. Публикация выполняется на защищённых refs вне MR. После прогона проверьте `dojo-import.json` и соответствие ветки и SHA в Dojo. Резервируйте PostgreSQL, media и приватную конфигурацию, проверяйте восстановление и согласуйте срок хранения находок. [Документация интеграции](infra/defectdojo/README.md)

## 5. Подготовить базы для офлайн-проверки Trivy

OpenGrep, Gitleaks и Trivy запускаются с `network_mode: none`. Trivy читает снимок исходников через read-only mount, пропускает загрузку баз и работает с Docker-томом `trivy-cache`. Сетевой доступ есть у отдельного сервиса `trivy-db-update`. Ему доступен только том кэша, без исходников, отчётов и Docker socket. Docker daemon может скачивать закреплённый образ при подготовке окружения. [Конфигурация Compose](compose.yaml) · [Офлайн-режим Trivy](https://trivy.dev/docs/v0.69/guide/advanced/air-gap/)

Из корня SecureCode на runner заполните кэш перед первым `full` и обновляйте его отдельной задачей, например раз в сутки, между проверками. Используйте UID и GID пользователя, от имени которого выполняются сканирования.

```bash
export LOCAL_UID=$(id -u) LOCAL_GID=$(id -g)
docker compose run --rm -T --no-deps trivy-cache-init
docker compose run --rm -T --no-deps trivy-db-update
# Для идентификации Java-артефактов, если она нужна:
docker compose run --rm -T --no-deps trivy-db-update image --cache-dir /cache --download-java-db-only --skip-version-check
```

По умолчанию загрузчик использует `mirror.gcr.io`. Для закрытого контура задайте адреса одобренных OCI-репозиториев через `TRIVY_DB_REPOSITORY` и `TRIVY_JAVA_DB_REPOSITORY` либо перенесите проверенные каталоги `db/` и `java-db/` с отдельного узла. Разрешите доступ к registry только среде обновления. Ограничения сети самого runner и загрузка образов настраиваются отдельно. [Настройки баз Trivy](https://trivy.dev/docs/latest/configuration/db/)

Trivy проверяет наличие метаданных и корректность даты `UpdatedAt` базы CVE и установленной Java DB. Ограничение возраста **48 часов временно отключено для пилота** в `compose.yaml`; просроченная база сейчас не блокирует сканирование. Ошибки метаданных и чтения базы остаются техническими ошибками. Старая база не содержит новых CVE. Обновляйте базы в одном экземпляре, вне активных сканирований. Сверьте список пакетов и транзитивных зависимостей на вашем Java-проекте: в офлайн-режиме Trivy пропускает обращения к Maven-репозиториям. Для применения в GitLab опубликуйте проверенную ревизию SecureCode и обновите обе ссылки на SHA из шага 3.

## 6. Приёмка и эксплуатация

| Симптом | Что проверить |
| --- | --- |
| Job долго в `pending` | Runner online, тег `securecode`, назначение проекту, protected ref, лимит параллельности. |
| Pipeline не создаётся | Ошибка CI Lint, существующий `workflow`, доступ GitLab к include и совпадение SHA. |
| Runner не скачивает инструмент или образ | Доступ от имени runner и Docker daemon, внутренний CA, registry и закреплённые версии. |
| Trivy упал или не видит ожидаемые пакеты | Содержимое и возраст баз, доступ к зеркалу, lock-файлы и покрытие Java в выбранном режиме. |
| Отчёт есть в GitLab, но отсутствует в Dojo | Protected ref, тип File у токена, запись проекта в закреплённом SHA, TLS и `dojo-import.json`. |

Проверьте на согласованном тестовом репозитории один полный прогон, рост диска, доступ к артефактам только для нужных ролей, успешную публикацию и ожидаемый отказ при недоступной базе. Отчёты могут содержать пути, фрагменты кода и сведения о зависимостях. У текущего CI-шаблона артефакты доступны с роли Developer и хранятся 7 дней. Сравните это с политикой команды до подключения реального кода. После разбора первых результатов отдельно согласуйте блокирующий gate и привязку deploy к результату проверки.

Для остановки Dojo с сохранением данных используйте `docker compose -f infra/defectdojo/compose.yaml stop`. Для отката CI верните предыдущую проверенную пару SHA в include и `SECURECODE_REF`. Обновление Dojo согласуйте отдельно от CI, поскольку откат образа после миграции может требовать восстановления базы из резервной копии.

## Дополнительные материалы

- [Структура репозитория](STRUCTURE.md) и [архитектура](docs/03-capabilities-and-architecture.md).
- [Подробный runbook](docs/05-runbook.md), [демонстрационный стенд](lab/security-demo/README.md) и [ограничения](docs/04-limitations-and-roadmap.md).
- [История](docs/01-history.md), [измерения](docs/02-tools-and-evidence.md), [архив](docs/archive/README.md) и [материалы защиты](docs/defense/README.md).

## Поставка через Docker Hub

Подготовка образов, отдельная база Trivy и установка из приватного registry: [инструкция](docker/registry/README.md). Публикация выполняется отдельно; текущий CI автоматически на этот способ не переключается.

### Серверный запуск из `.env`

```bash
python3 scripts/server.py init
# При необходимости отредактировать .env
python3 scripts/server.py check
python3 scripts/server.py up
python3 scripts/server.py status
```

Подготовка Docker, создание CI-токена и подключение Runner:
[инструкция деплоя](docs/07-server-deployment.md). Секреты генерируются локально,
не попадают в Git; существующая БД не сбрасывается.
