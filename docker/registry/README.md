# Поставка SecureCode через приватный Docker Hub

## Что подготовлено

- `securecode-bundle` — образ с архивом исходников инструмента и SHA-256; из него извлекается комплект на сервер. Это **не исполняемый контейнер сканера**.
- `securecode-dojo` и `securecode-nginx` — Dojo с встроенными UI и брендингом, без зависимости от UI-папки на сервере.
- OpenGrep поставляется отдельным образом. Trivy, Gitleaks, PostgreSQL и Valkey используются по закреплённым версиям из Compose.
- База Trivy, данные Dojo, токены и Community Rules в образы поставки не входят.

На сервере остаются необходимы Python 3.9+, Git, Bash, Docker Engine и Compose **2.24.4+**. Не требуется передавать Docker socket контейнеру инструмента: orchestration выполняется на хосте. Набор внешних правил устанавливается отдельно и проверяется по lock-файлу.

## Сборка на машине подготовки

Из корня репозитория. Используйте новый путь контекста вне проекта:

```bash
python3 -m securecode.delivery.registry_bundle --output /tmp/securecode-context-0.1.0
export SECURECODE_REGISTRY=YOUR_DOCKERHUB_NAMESPACE SECURECODE_VERSION=0.1.0

docker build --network none -f docker/registry/bundle.Dockerfile --build-arg VERSION="$SECURECODE_VERSION" -t "$SECURECODE_REGISTRY/securecode-bundle:$SECURECODE_VERSION" /tmp/securecode-context-0.1.0
docker build --network none -f docker/registry/dojo.Dockerfile -t "$SECURECODE_REGISTRY/securecode-dojo:$SECURECODE_VERSION" /tmp/securecode-context-0.1.0
docker build --network none -f docker/registry/nginx.Dockerfile -t "$SECURECODE_REGISTRY/securecode-nginx:$SECURECODE_VERSION" /tmp/securecode-context-0.1.0
```

Публикация выполняется отдельно после проверки состава и создания **приватных** репозиториев:

```bash
docker login
docker push "$SECURECODE_REGISTRY/securecode-bundle:$SECURECODE_VERSION"
docker push "$SECURECODE_REGISTRY/securecode-dojo:$SECURECODE_VERSION"
docker push "$SECURECODE_REGISTRY/securecode-nginx:$SECURECODE_VERSION"
```

Сборка по умолчанию использует архитектуру Docker-хоста. Локальный тест на Mac ARM не подтверждает запуск на Linux AMD64. Перед поставкой на AMD64 нужно собрать и проверить эту платформу; OpenGrep также должен соответствовать архитектуре сервера. Секреты и `.state` не передаются в контекст. `--network none` запрещает сеть в RUN, но Docker всё ещё может обращаться к registry за базовыми образами.

## Установка комплекта на сервер

Используйте новую папку; обновление поверх существующих конфигураций и данных не выполняется этим примером.

```bash
export SECURECODE_REGISTRY=YOUR_DOCKERHUB_NAMESPACE SECURECODE_VERSION=0.1.0
docker login
docker pull "$SECURECODE_REGISTRY/securecode-bundle:$SECURECODE_VERSION"
mkdir securecode-install
cd securecode-install
bundle_container=$(docker create "$SECURECODE_REGISTRY/securecode-bundle:$SECURECODE_VERSION")
docker cp "$bundle_container:/release/." .
docker rm "$bundle_container"
sha256sum -c securecode.tar.gz.sha256
tar -xzf securecode.tar.gz
python3 -m securecode.delivery.release_bundle --verify securecode.tar.gz
```

На macOS вместо `sha256sum -c` можно использовать `shasum -a 256 -c`. Загружайте комплект из доверенного приватного namespace; после публикации зафиксируйте digest образов в конфигурации развёртывания, а не используйте изменяемый `latest`.

### Сканеры, правила и база Trivy

```bash
python3 scripts/setup_opengrep.py
python3 scripts/setup_community_rules.py
docker compose pull trivy trivy-cache-init trivy-db-update gitleaks
export LOCAL_UID=$(id -u) LOCAL_GID=$(id -g)
docker compose run --rm -T --no-deps trivy-cache-init
docker compose run --rm -T --no-deps trivy-db-update
SOURCE_DIR="/путь/к/приложению" SCAN_MODE=parallel SCAN_PROFILE=full bash scripts/scan.sh
```

Первичная подготовка требует доступа к источникам образов, OpenGrep, правил и базы CVE. Это **не установка без интернета**. Для закрытого контура образы, закреплённые правила и базу переносят через одобренные внутренние источники. База остаётся в томе `afm-kz-securecode_trivy-cache`; последующие обновления — той же командой `trivy-db-update`. Сканирование базы не скачивает. Контроль её возраста временно отключён для пилота.

### Dojo с готовым UI

Создать локальные пароли, не запуская штатный setup целиком:

```bash
python3 -c 'from securecode.integrations.defectdojo.setup_dojo import configure; configure()'
docker compose -f infra/defectdojo/compose.yaml -f infra/defectdojo/compose.registry.yaml pull
docker compose -f infra/defectdojo/compose.yaml -f infra/defectdojo/compose.registry.yaml up -d
```

UI после завершения инициализации: `http://127.0.0.1:8088`. Пароль admin — в `infra/defectdojo/.state/admin-password`; не публикуйте этот файл. Адреса сервера, HTTPS и разрешённые hosts задаются отдельно. Для удалённого доступа по умолчанию используйте SSH-туннель либо согласованный reverse proxy.

После готовности Dojo создать служебную учётную запись импорта:

```bash
python3 -c 'from securecode.integrations.defectdojo.setup_dojo import provision; provision()'
```

Запись проекта и публикация результатов настраиваются по основному README. Сам scan не импортирует отчёт автоматически. Текущий GitLab CI-шаблон по-прежнему загружает инструмент по SHA из GitHub; этот комплект не переключает CI на Docker Hub автоматически.

Не используйте `down -v` для обычного обновления: это удаляет данные. Перед обновлением Dojo нужны резервная копия и согласование миграций. Описанные образы не меняют существующее локальное развёртывание, пока не применён `compose.registry.yaml`.

## Что проверено локально

- Сборка всех трёх образов на текущей архитектуре Docker Desktop.
- Извлечение комплекта из образа, SHA-256 и манифест архива.
- Исключение `.state`, отчётов, внешних правил и локального TODO из поставки.
- Параллельный full-скан Java-примера в отдельной извлечённой папке; все три сканера завершились успешно. Правила были скопированы отдельно для теста, использована существующая база Trivy.
- Compose с registry override, наличие UI/брендинга и синтаксис Python UI в образах.

Не проверены: публикация/скачивание через аккаунт Docker Hub, другая архитектура, чистая установка Dojo с новой БД, нагрузка полного стенда. В registry ничего автоматически не отправляется.
