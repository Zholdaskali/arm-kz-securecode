# Правила и базы сканеров

| Сканер | Что использует | Где смотреть |
| --- | --- | --- |
| **OpenGrep** | YAML-правила для Java, Python, JavaScript и TypeScript | Локальный каталог `rules/community/` после установки. В контейнере доступен как `/rules/community/`. |
| **Trivy** | База известных CVE и, при необходимости, индекс Java-артефактов | Docker-том `afm-kz-securecode_trivy-cache`. В контейнере это `/cache/db/` и `/cache/java-db/`. |
| **Gitleaks** | Встроенные правила поиска секретов | Правила поставляются в образе. Образ и параметры запуска указаны в [compose.yaml](../compose.yaml). |

## OpenGrep

После установки откройте `rules/community/` в дереве IDE. Внутри лежат папки `java/`, `python/`, `javascript/`, `typescript/`, а также `catalog.json` с каталогом и `provenance.json` с происхождением набора. Файлы внешних правил игнорируются Git и устанавливаются отдельно.

```bash
python3 scripts/setup_community_rules.py
```

Источник, коммит и состав устанавливаемого набора закреплены в [community-rules.lock.json](../config/community-rules.lock.json). Исправления набора описаны в [community_patches.py](../securecode/rules/community_patches.py). Версия самого движка зафиксирована в [opengrep.lock.json](../config/opengrep.lock.json). Политика блокировки Java находится в [java-reviewed-gate.json](../config/java-reviewed-gate.json).

## Trivy

В Docker-томе лежат `/cache/db/trivy.db` и `/cache/db/metadata.json`. На Docker Desktop хранение тома находится внутри виртуальной машины Docker. В дереве проекта удобно открыть этот файл как карту, а версию и дату базы прочитать через Compose.

```bash
docker volume inspect afm-kz-securecode_trivy-cache
docker compose run --rm --pull never --no-deps --entrypoint cat trivy /cache/db/metadata.json
```

`UpdatedAt` показывает дату формирования базы, `DownloadedAt` — дату её загрузки в кэш. Настройки обновления и контроль свежести описаны в [README](../README.md#5-подготовить-базы-для-офлайн-проверки-trivy). OpenGrep, Trivy и Gitleaks запускаются из [модуля сканирования](../securecode/scanning/run_scan.py). Их результаты ищите в `reports/` или в артефактах CI.
