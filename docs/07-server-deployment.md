# Деплой SecureCode на сервер: локальный пилот

Сценарий: **Ubuntu Server 24.04 уже установлена**, GitLab и Dojo пока нет,
доступ пользователей только через SSH-туннель. Все команды, кроме явно
отмеченных, выполняются на сервере. Для другой ОС команды установки нужно
адаптировать.

Ориентир ресурсов:
[8 vCPU / 12 ГиБ RAM / 40 ГБ свободного SSD под компоненты](06-deployment-resources.md).
Это бюджет пилота, не доказанный минимум. Нужны SSH, sudo и доступ к источникам
образов, OpenGrep, правил и базы Trivy. Docker Hub-публикация ещё не выполнена;
ниже установка из архива текущей рабочей версии.

## Как читать эту инструкцию

Есть два места работы: **ваш ноутбук** и **выделенный сервер**. Перед каждым
этапом указано, где выполнять команды. `user@SERVER_IP` нужно заменить на
своего SSH-пользователя и IP сервера. Подключиться к серверу:

```bash
ssh user@SERVER_IP
```

Далее в этой инструкции папка установки на сервере всегда одна:
**`/opt/securecode`**. Не смешивать её с папкой проекта на ноутбуке.

### Где что будет находиться

| Где | Путь или адрес | Что это и что с ним делать |
| --- | --- | --- |
| Ноутбук | Корень проекта, рядом с `README.md` и `compose.yaml` | Здесь собрать архив для передачи на сервер |
| Ноутбук → сервер | `/tmp/securecode-server.tar.gz` | Архив поставки. После проверки и распаковки можно удалить |
| Сервер | `/opt/securecode` | Установленный инструмент. Отсюда выполнять команды `scripts/server.py` |
| Сервер | `/opt/securecode/.env` | Основные настройки и первоначальные секреты. Редактировать: `nano /opt/securecode/.env` |
| Сервер | `/opt/securecode/infra/defectdojo/.state/` | Служебные настройки Dojo, первоначальный пароль и CI-токен. Скрипт формирует их автоматически |
| Сервер | `/opt/securecode/lab/local-gitlab/.state/root-password` | Первоначальный пароль `root` нового GitLab |
| Сервер | Docker volumes | БД с карточками, данные GitLab и база Trivy. Они находятся вне исходного кода; распаковка архива их не создаёт и не переносит |
| Сервер | `/opt/securecode/reports/` | Рабочие результаты сканирования. CI также сохраняет опубликованные отчёты в artifacts своей задачи |
| Браузер ноутбука | `http://127.0.0.1:8088` через SSH-туннель | Интерфейс Dojo на сервере |
| Браузер ноутбука | `http://127.0.0.1:8929` через SSH-туннель | Интерфейс GitLab на сервере |

### Что делать по порядку

1. **На сервере:** установить Docker, Compose и Python — раздел 1.
2. **На ноутбуке:** собрать архив и отправить его — начало раздела 2.
3. **На сервере:** распаковать в `/opt/securecode` — конец раздела 2.
4. **На сервере:** создать `.env`, проверить настройки и запустить сервисы — разделы 3–4.
5. **На ноутбуке:** открыть SSH-туннель и зайти в браузер — раздел 5.
6. **На сервере и в GitLab:** настроить Runner, сканеры и проект — разделы 6–10.
7. Запустить pipeline и проверить появление отчёта в Dojo — раздел 11.

**После раздела 5 работают интерфейсы. Автоматические проверки приложения
начнут работать только после настройки Runner и CI в разделах 6–10.**

## 1. Проверить сервер и установить Docker

```bash
cat /etc/os-release
uname -m
free -h
df -h /
sudo apt-get update
sudo apt-get install -y ca-certificates curl git python3
```

Установить Docker Engine и Compose по
[официальной инструкции для Ubuntu](https://docs.docker.com/engine/install/ubuntu/#install-using-the-repository).
Проверить:

```bash
sudo systemctl enable --now docker
sudo docker info
sudo docker compose version
sudo usermod -aG docker "$USER"
```

Выйти из SSH и подключиться заново, затем `docker info` должен работать без
sudo. Группа `docker` предоставляет широкие права на сервере: этот сценарий
предназначен для доверенного пилота, не для выполнения произвольного CI из
внешних MR.

## 2. Перенести рабочую версию SecureCode

**На ноутбуке**, из корня проекта:

```bash
python3 -m securecode.delivery.release_bundle --output /tmp/securecode-server.tar.gz
shasum -a 256 /tmp/securecode-server.tar.gz
scp /tmp/securecode-server.tar.gz user@SERVER_IP:/tmp/
```

Заменить `user` и `SERVER_IP` на SSH-пользователя и IP сервера. Не копировать с
ноутбука `.state`, токены, БД, Docker volumes и локальный runner.

**На сервере:** сравнить SHA-256 с показанным на ноутбуке, затем распаковать в
новую пустую папку:

```bash
sha256sum /tmp/securecode-server.tar.gz
sudo install -d -m 0755 -o "$USER" -g "$(id -gn)" /opt/securecode
tar -xzf /tmp/securecode-server.tar.gz -C /opt/securecode
cd /opt/securecode
python3 -m securecode.delivery.release_bundle --verify /tmp/securecode-server.tar.gz
```

Архив включает Python-код, конфигурации и UI, но не внешние Community Rules. На
сервере проверяются именно перенесённые локальные изменения, а не случайная
старая версия с GitHub.

## 3. Подготовить один `.env`

Из `/opt/securecode`:

```bash
python3 scripts/server.py init
nano .env
python3 scripts/server.py check
```

`init` создаёт `.env` с разными случайными секретами и правами `600`.
Значения не выводятся в терминал. Если Dojo уже настроен в этой папке,
скрипт переносит его существующие секреты. Готовый `.env` не перезаписывается.
Если `.env` уже создан для сканеров и в нём нет серверных параметров,
сохранить его приватную резервную копию, переименовать, выполнить `init`, затем
перенести нужные несекретные настройки сканирования из резервной копии.
Не создавать новый `.env` поверх существующей БД с потерянной `.state`:
нужно восстановить её из резервной копии.

| Переменная | Что меняет |
| --- | --- |
| `DEPLOY_GITLAB=true` / `false` | Запускать ли свой GitLab вместе с Dojo; внешний GitLab скрипт не устанавливает |
| `DOJO_PORT`, `GITLAB_PORT` | Локальные порты UI, по умолчанию 8088 и 8929 |
| `SERVER_RESTART=unless-stopped` | Автозапуск сервисов после перезагрузки Docker; `no` — ручной запуск |
| `POSTGRES_PASSWORD` | Первичный пароль PostgreSQL |
| `DOJO_ADMIN_USER`, `DOJO_ADMIN_PASSWORD` | Первичная учётная запись администратора Dojo |
| `DOJO_ADMIN_MAIL` | Email при первоначальном создании администратора |
| `DOJO_SECRET_KEY`, `DOJO_AES_KEY` | Ключи Django и шифрования данных Dojo |
| `GITLAB_ROOT_PASSWORD` | Пароль root при первоначальной установке GitLab |
| `SOURCE_DIR`, `SCAN_PROFILE`, `SCAN_MODE`, `LANGUAGE_PROFILE` | Репозиторий и настройки команды `server.py scan` |

Секреты — однострочные значения. Можно использовать одинарные кавычки вокруг
значения, например `POSTGRES_PASSWORD='my-password$123'`. Подстановка `$VAR`
и исполнение `$(command)` скриптом не выполняются. Не делать `source .env`.

Пароли БД, первичные пароли пользователей и ключи шифрования **не ротируются
простым редактированием `.env` после установки**. Скрипт остановится до
перезаписи служебных файлов, если заметит такую замену. Менять пароль
пользователя нужно штатными средствами приложения, пароль БД — отдельной
процедурой с обновлением БД и конфигурации. После смены через UI первичный
пароль из `.env` уже не является текущим паролем пользователя.

## 4. Запустить GitLab и DefectDojo

```bash
python3 scripts/server.py up
python3 scripts/server.py status
```

`up` применяет `.env`, поднимает контейнеры, но не запускает pipeline,
сканирование или GitLab Runner. Первая инициализация может занять несколько
минут. `initializer` со статусом `Exited (0)` — нормальное завершение подготовки БД.

При стандартных портах проверить готовность:

```bash
curl -fsS -o /dev/null http://127.0.0.1:8088/login
curl -fsS http://127.0.0.1:8929/-/readiness
```

После готовности Dojo создать технический аккаунт для импорта:

```bash
python3 scripts/server.py provision
```

API-токен сохраняется в `infra/defectdojo/.state/ci-token` с правами `600`.
Повторная команда использует существующий токен. Он не выводится в терминал;
перенос в защищённую File-переменную GitLab описан ниже. Пароли из `.env`
не передаются сканерам. `.state/*.env` и файл пароля GitLab формируются
автоматически — вручную их править не нужно.

После изменения портов или политики автозапуска:

```bash
python3 scripts/server.py check
python3 scripts/server.py up
```

Остановка без удаления БД и карточек:

```bash
python3 scripts/server.py stop
```

Не включать `.env`, `.state`, токены и резервные копии БД в Git, Docker-образ
или передаваемый архив. `.env` и `.state` нужны в защищённой резервной копии
сервера вместе с БД. Для localhost-пилота порты остаются привязаны к `127.0.0.1`.
Если порты изменены, заменить их и в SSH-туннеле, и в URL CI.

**Не запускать `python3 lab/local-gitlab/setup.py`: он предназначен для Mac
ARM64 и старой лаборатории.**

## 5. Открыть UI с ноутбука

**На ноутбуке**, в отдельном терминале:

```bash
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 8929:127.0.0.1:8929 -L 8088:127.0.0.1:8088 user@SERVER_IP
```

Пока SSH-соединение открыто:

- GitLab: `http://127.0.0.1:8929`, пользователь `root`.
- Dojo: `http://127.0.0.1:8088/securecode/overview/`, пользователь `admin`.

Если эти порты уже заняты локальными GitLab/Dojo ноутбука, остановить их перед
подключением туннеля. Серверные порты остаются привязанными к `127.0.0.1`;
открывать 8088/8929 в firewall не требуется. У сервера есть собственный IP, но в
браузере используются адреса localhost ноутбука, перенаправленные SSH.

nginx GitLab обслуживает GitLab; nginx Dojo отдаёт статические файлы и передаёт
страницы/API приложению Dojo. Оба уже входят в Compose. Дополнительный nginx,
DNS и TLS-сертификат для просмотра через SSH-туннель не нужны.

## 6. Установить GitLab Linux Runner

Используется **Shell executor на том же сервере**, не контейнер Runner. Поэтому
`127.0.0.1:8929` и `127.0.0.1:8088` доступны ему напрямую. Для отдельной VM
runner или Docker executor эти адреса означают другой хост: потребуется новая
сетевая настройка.

Ниже версия Runner, использовавшаяся в пилоте. При обновлении GitLab
совместимость версий проверяется отдельно. Установка соответствует
[официальной схеме Linux Runner](https://docs.gitlab.com/runner/install/linux-manually/).

```bash
mkdir -p /tmp/securecode-runner-install
cd /tmp/securecode-runner-install
export RUNNER_VERSION=19.5.3
case "$(uname -m)" in
  x86_64) export RUNNER_ARCH=amd64 ;;
  aarch64|arm64) export RUNNER_ARCH=arm64 ;;
  *) echo 'Unsupported architecture'; exit 1 ;;
esac
curl -fL "https://s3.dualstack.us-east-1.amazonaws.com/gitlab-runner-downloads/v${RUNNER_VERSION}/binaries/gitlab-runner-linux-${RUNNER_ARCH}" -o gitlab-runner
curl -fL "https://s3.dualstack.us-east-1.amazonaws.com/gitlab-runner-downloads/v${RUNNER_VERSION}/release.sha256" -o release.sha256
python3 - <<'PY'
import hashlib, os
from pathlib import Path
name = 'binaries/gitlab-runner-linux-' + os.environ['RUNNER_ARCH']
expected = next(line.split()[0] for line in Path('release.sha256').read_text().splitlines() if line.split()[-1] == name)
assert hashlib.sha256(Path('gitlab-runner').read_bytes()).hexdigest() == expected, 'Runner checksum mismatch'
print('Runner checksum OK')
PY
sudo install -m 0755 gitlab-runner /usr/local/bin/gitlab-runner
id gitlab-runner || sudo useradd --create-home --shell /bin/bash gitlab-runner
sudo usermod -aG docker gitlab-runner
sudo chown -R gitlab-runner:gitlab-runner /opt/securecode
sudo gitlab-runner install --user=gitlab-runner --working-directory=/home/gitlab-runner
sudo systemctl enable --now gitlab-runner
```

Смена владельца `/opt/securecode` делается для одного доверенного runner. Он
должен иметь возможность создавать отчёты и кэш инструмента. Первичные пароли
после смены владельца читать через sudo, не расширяя права `.state`.

## 7. Подготовить сканеры от имени Runner

```bash
sudo -u gitlab-runner -H bash -c 'cd /opt/securecode && python3 scripts/setup_opengrep.py && python3 scripts/setup_community_rules.py'
sudo -u gitlab-runner -H bash -c 'cd /opt/securecode && docker compose pull trivy trivy-cache-init trivy-db-update gitleaks'
sudo -u gitlab-runner -H bash -c 'cd /opt/securecode && export LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) && docker compose run --rm -T --no-deps trivy-cache-init && docker compose run --rm -T --no-deps trivy-db-update'
```

OpenGrep собирается для архитектуры сервера; macOS ARM-образ не нужно переносить
на Linux AMD64. Внешние правила устанавливаются по lock-файлу. Обновление базы
Trivy требует сети, сами сканеры работают без неё. Проверка возраста базы
временно отключена для пилота.

Контрольный запуск:

```bash
sudo -u gitlab-runner -H bash -c 'cd /opt/securecode && SOURCE_DIR=/opt/securecode/examples/java-demo SCAN_MODE=parallel SCAN_PROFILE=full bash scripts/scan.sh'
```

Проверить `reports/run.json` и `reports/review.md`. Это только проверка
установки; она не доказывает покрытие приложения компании.

## 8. Создать проект приложения и зарегистрировать Runner

В GitLab создать приватный проект, добавить исходники приложения и основную
ветку `main`. В **Settings → Repository → Branch rules** убедиться, что `main`
защищена.

В **Settings → CI/CD → Runners → New project runner**:

- тег `securecode`;
- Run untagged — выключить;
- Protected — включить.

Полученный authentication token ввести интерактивно на сервере:

```bash
sudo gitlab-runner register
```

URL: `http://127.0.0.1:8929`; executor: `shell`. Токен не помещать в командную
строку, историю shell и документацию.

В `/etc/gitlab-runner/config.toml` установить глобальный `concurrent = 1`, а в
секции этого runner — `limit = 1`. Остальные поля регистрации сохранить.

```bash
sudo systemctl restart gitlab-runner
sudo gitlab-runner verify
sudo -u gitlab-runner -H bash -c 'python3 --version && git --version && docker info >/dev/null && docker compose version'
```

В GitLab runner должен быть online и назначен этому проекту. `verify` проверяет
связь; фактическое выполнение подтверждается первой job.

## 9. Зарегистрировать приложение для импорта в Dojo

На сервере отредактировать `/opt/securecode/config/projects.json`, сохраняя
структуру `schema_version` и массива `projects`. В массив добавить запись своего
приложения:

```json
{
	"id": "pilot-app",
	"name": "Пилотное приложение",
	"repository": "http://127.0.0.1:8929/root/pilot-app.git",
	"default_branch": "main",
	"languages": ["java"],
	"responsible_team": "Команда проекта",
	"source_path": "."
}
```

`repository`, язык и ветку заменить фактическими. `id` используется в следующем
шаге. Это регистрация внутри SecureCode, не номер проекта GitLab. Отдельно
создавать продукт в Dojo не требуется: импорт создаёт его при наличии прав
сервисной учётной записи.

В GitLab проекта добавить CI/CD Variables:

| Key                          | Значение                                | Настройки                                     |
| ---------------------------- | --------------------------------------- | --------------------------------------------- |
| `SECURECODE_DOJO_URL`        | `http://127.0.0.1:8088`                 | Variable, Protected                           |
| `SECURECODE_DOJO_PROJECT`    | `pilot-app`                             | Variable, Protected                           |
| `SECURECODE_DOJO_TOKEN_FILE` | Содержимое серверного `.state/ci-token` | **File**, Protected, Masked; Expand выключить |

Токен не показывать в логах. Этот пилот использует служебную учётную запись
уровня типа продукта SecureCode; доступ ограничен не одним продуктом. Перед
добавлением реальных проектов нужно согласовать область доступа.

## 10. Подключить CI к приложению

В репозитории **приложения**, не инструмента, добавить `.gitlab-ci.yml`. Если CI
уже существует, объединить job со своими stages/workflow, не перезаписывать
существующий pipeline.

```yaml
stages: [test]

securecode:
  stage: test
  tags: [securecode]
  resource_group: securecode-local
  timeout: 30 minutes
  allow_failure: false
  variables:
    SCAN_MODE: parallel
  rules:
    - if:
        '$CI_PIPELINE_SOURCE == "web" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
        && $CI_COMMIT_REF_PROTECTED == "true"'
  script:
    - |
      set -eu
      umask 077
      export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
      tool=/opt/securecode
      output=$(mktemp -d)
      trap 'rm -rf "$output"' EXIT
      status=0
      python3 "$tool/scripts/ci_scan.py" --project-root "$CI_PROJECT_DIR" --output "$output" --profile full --mode report --language-profile auto || status=$?
      python3 "$tool/scripts/ci_publish.py" --reports "$tool/reports" --output "$output" || status=2
      test ! -L .securecode-reports
      mkdir -p .securecode-reports
      for file in "$output"/*; do
        if [ -f "$file" ]; then cp "$file" .securecode-reports/; fi
      done
      exit "$status"
  artifacts:
    when: always
    expire_in: 7 days
    access: developer
    paths:
      - .securecode-reports/
```

Этот пример намеренно запускается **вручную на защищённой основной ветке**,
использует подготовленную локальную версию инструмента и не скачивает её с
GitHub при каждой job. `report` не блокирует по severity, но технический сбой
делает job красной.

Пример не включает автоматические MR/push/nightly-проверки. Их подключают после
проверки установки, используя [основной CI-шаблон](../ci/gitlab/securecode.yml)
и согласованную политику. Текущий publisher импортирует только защищённую
основную ветку, не MR.

## 11. Проверить всю цепочку

1. В GitLab открыть **Build → Pipelines → New pipeline**, выбрать `main` и
   запустить.
2. Убедиться, что job взял нужный runner, профиль `full`, режим `parallel`.
3. Открыть артефакты `.securecode-reports/run.json`, `review.md`, `gate.md`.
4. Проверить статусы всех сканеров, наличие сведений о пакетах Trivy и
   отсутствие технических ошибок.
5. В `dojo-import.json` проверить статус `complete`; открыть Dojo → проект →
   коммит → запуск.
6. Сопоставить SHA и run ID; наличие самого UI не доказывает работу импорта.

Известные ограничения: OpenGrep 2.0.0 частично разобрал Java switch-patterns в
Fineract, а Trivy не получил пакеты из его Gradle-снимка. Нельзя считать такой
результат полной успешной проверкой или маскировать его отключением ошибок.
[Результат большого проекта](06-deployment-resources.md).

## 12. Остановка и повторный запуск

**На сервере**, из папки установки:

```bash
cd /opt/securecode
sudo systemctl stop gitlab-runner
python3 scripts/server.py stop
```

Если Runner ещё не установлен, команду `systemctl` пропустить.
`stop` останавливает контейнеры, но сохраняет БД, карточки и данные GitLab.

Чтобы снова запустить установленный стенд:

```bash
cd /opt/securecode
python3 scripts/server.py up
python3 scripts/server.py status
sudo systemctl start gitlab-runner
```

После запуска открыть SSH-туннель на ноутбуке по разделу 5. Для применения
изменений `.env` использовать `up`, а не старую команду Compose `start`.

При `SERVER_RESTART=unless-stopped` сервисы автоматически поднимаются после
перезапуска Docker, если до этого не были остановлены вручную. При `no` запуск
ручной. Runner управляется отдельно через `systemctl`.
**Не использовать `down -v` для обычной остановки: эта команда удаляет тома.**

## Статус инструкции

Команды согласованы с текущими скриптами и Compose; установка Ubuntu с нуля и
end-to-end Linux AMD64 в этой сессии не выполнялись. Локальный полный стенд
проверялся на Mac ARM64. Docker Hub не обязателен для этой схемы. Переход к
круглосуточной эксплуатации требует backup/restore, мониторинга диска и ошибок,
автоматического обновления базы и политики обновлений инструмента.
