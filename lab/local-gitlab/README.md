# Локальный GitLab-стенд

GitLab CE и выделенный shell runner на Mac ARM64. Веб-порт привязан к
`127.0.0.1:8929`; приложение и ловушки не собираются и не исполняются.
Это персональный стенд для доверенных изменений: shell runner работает с правами
пользователя ноутбука и Docker. Не подключайте сторонние MR и production-секреты.

## Состав

- `compose.yaml`: официальный GitLab CE с закреплённым digest, 4 ГБ RAM,
  отключёнными Prometheus, KAS и registry. Данные сохраняются в Docker volumes.
- `.state/`: приватные пароли, API token (30 дней), Runner, checkout и отчёты;
  каталог исключён из Git. Не публикуйте его.
- `provision.py`: создаёт два приватных проекта, Runner с concurrency=1 и ночное
  расписание `03:17 Asia/Almaty`. Сам ноутбук и Docker должны работать в это время.
- Django импортируется с сохранением upstream-лицензии и SHA. Дополнительные
  файлы `securecode_lab_cases/` содержат 8 Python-ловушек, безопасные сравнения,
  фиктивный токен и декларацию log4j-core 2.14.1. Зависимости не устанавливаются.
- `check_traps.py`: пропуск ожидаемой находки или срабатывание на безопасном
  примере приводит к ошибке CI. Находки в upstream-коде оцениваются отдельно.

## Работа со стендом

Для ежедневной работы используйте [шпаргалку команд](../../docs/archive/demo-commands.md):
`python3 lab/local-gitlab/manage.py` покажет справку. Последовательность:
`setup` один раз, затем `start` → `demo` или `mr` → `results` → `stop`.
Команды `demo` / `mr` обновляют доверенный снимок SecureCode из последнего
коммита; обычный `setup.py` существующий снимок не обновляет.
Для автоматической публикации в DefectDojo настройте protected-переменные по
шпаргалке. [Сквозная приёмка интеграции](defectdojo-validation.md) описывает
проверку MR без токена и full-публикацию из защищённой `main`.

Из корня SecureCode:

```sh
python3 lab/local-gitlab/setup.py
```

Setup создаёт приватный пароль, проверяет SHA256 официального Runner 19.5.3,
скачивает Django и ждёт готовности GitLab (`/-/readiness`), затем запускает provisioning.
Первичная загрузка Docker-образа и миграции занимают больше времени, чем обычный запуск.
После настройки: <http://127.0.0.1:8929/root/django-security-lab>.
Вход: `root`, пароль в `.state/root-password` (не копировать в чат).

Основная ветка и ночное расписание запускают full; MR запускает fast.
Прямой push в main запрещён, для слияния требуется успешный pipeline.
Отчёты job: `.securecode-reports/`, в том числе `traps.md`. В fast SCA отмечается
`NOT_CHECKED_FAST`, а не успешной проверкой. Все сканеры анализируют весь checkout.
Конфигурация лабораторного job использует абсолютный путь к отдельному локальному
снимку SecureCode; переносимый шаблон для настоящего GitLab — `ci/gitlab/securecode.yml`.

Для тестового MR: `python3 lab/local-gitlab/smoke_mr.py`.
Для новых ловушек изменяйте `.state/django-lab` в отдельной ветке и добавляйте
ожидания в `securecode_lab_cases/expected.json`. Новые типы SCA/secret-ловушек
требуют соответствующего условия в `check_traps.py` доверенного снимка инструмента.
Проверка связывает rule ID с конкретным файлом; похожая находка в upstream не
засчитывается как обнаружение ловушки. [Результаты первого прогона](validation.md).

Остановить GitLab, сохранив данные:

```sh
docker compose -f lab/local-gitlab/compose.yaml stop
```

Runner работает отдельным процессом; PID хранится в `.state/runner.pid`, лог —
`.state/runner.log`. После перезагрузки ноутбука повторите `up -d` и provisioning.
Токен API потребуется перевыпустить после истечения срока; не удаляйте тома GitLab.

Источники: [Docker installation](https://docs.gitlab.com/install/docker/installation/),
[memory configuration](https://docs.gitlab.com/omnibus/settings/memory_constrained_envs/),
[Runner](https://docs.gitlab.com/runner/install/osx/).
