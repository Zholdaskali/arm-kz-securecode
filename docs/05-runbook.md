# 5. Запуск и повседневная работа

## Установка на сервер

Пошаговая инструкция с указанием, где выполнять команды и где находятся файлы:
[07-server-deployment.md](07-server-deployment.md).

## Запустить установленные сервисы

На сервере из папки SecureCode:

```bash
cd /opt/securecode
python3 scripts/server.py up
python3 scripts/server.py status
```

Это запускает GitLab (если включён в `.env`) и Dojo. Pipeline не создаётся.
Runner запускается отдельно: `sudo systemctl start gitlab-runner`.

## Проверить своё приложение без GitLab

Из корня SecureCode подготовить движок и Community Rules один раз:

```bash
python3 scripts/setup_opengrep.py
python3 scripts/setup_community_rules.py
```

Образы сканеров и базу Trivy подготовить по разделу 7 инструкции деплоя.
Указать существующую папку своего приложения:

```bash
SOURCE_DIR="/полный/путь/к/приложению" SCAN_PROFILE=full SCAN_MODE=parallel bash scripts/scan.sh
```

Результаты сохраняются в `reports/` внутри SecureCode. Ошибка сканера или
отсутствие покрытия не означает, что приложение безопасно. Этот локальный
запуск сам по себе не публикует результаты в Dojo.

Для настроек сканирования из `.env`:

```bash
python3 scripts/server.py scan
```

Эта команда требует подготовленный серверный `.env`; используется `SOURCE_DIR`.

## Проверка через GitLab

Подключение CI и регистрация проекта описаны в разделах 8–11
[инструкции деплоя](07-server-deployment.md). Изменения приложения отправляются
в его собственный репозиторий. Откройте pipeline, дождитесь завершения задачи,
затем проверьте соответствующий проект, коммит и запуск в Dojo.

Старые сценарии `lab/security-demo` удалены. Не используйте их команды из
исторических презентаций. Минимальные примеры в `examples/` оставлены для
проверки установки; тесты сканера находятся в `tests/`.

## Остановка

```bash
sudo systemctl stop gitlab-runner
cd /opt/securecode
python3 scripts/server.py stop
```

БД и карточки сохраняются. Не используйте `down -v` для обычной остановки.
