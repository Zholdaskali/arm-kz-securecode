# Java: анализ готовых классов в GitLab

SecureCode может дополнительно запускать SpotBugs 4.9.3 + FindSecBugs 1.14.0
на артефактах существующей сборки. Maven/Gradle и код приложения он не запускает.
Проверка необязательная: включается передачей каталога артефактов, работает и в fast,
и в full. В parallel запускается одновременно с остальными сканерами.

## Контракт артефактов

Доверенный build-job того же pipeline экспортирует каталог, например:

```text
securecode-bytecode/
  manifest.json
  classes/com/example/App.class
  deps/spring-core.jar
  deps/...
```

`manifest.json` содержит полный SHA проверяемого commit и относительные пути:

```json
{
  "source_commit": "0123456789abcdef0123456789abcdef01234567",
  "class_directories": ["classes"],
  "dependencies": ["deps/spring-core.jar"]
}
```

SHA записывает build-job из `CI_COMMIT_SHA`. Для нескольких модулей можно указать
несколько каталогов классов. Зависимости — реальные разрешённые JAR из сборки,
а не список координат из pom.xml. Пример выше показывает структуру, не полный
classpath Spring-приложения. Подготовка артефактов зависит от существующей сборки.

В каталоги классов можно передавать `target/classes` или Gradle `build/classes/...`:
ресурсы пропускаются, копируются только `.class`. Ссылки, специальные файлы,
выход за каталог, пустые классы и несовпадающий SHA отклоняются. Классы и JAR
копируются в отдельный временный снимок; хеши использованных файлов сохраняются
в `run.json`. Лимиты: 2 GiB, 100 000 записей дерева классов, 256 MiB на файл,
120 секунд на подготовку. Это ограниченный профиль, не обещание поддержки
любой версии Java или размера проекта.

SHA в манифесте — заявление доверенного build-job о происхождении артефактов.
Он не доказывает, что произвольные присланные классы действительно собраны из этих исходников.

## Подключение к существующему GitLab pipeline

Сначала build-job сохраняет каталог выше через `artifacts.paths`. Затем job,
расширяющий `.securecode`, получает его через `needs`:

```yaml
securecode:
  extends: .securecode
  needs:
    - job: build  # имя существующей сборки вашего приложения
      artifacts: true
  variables:
    SECURECODE_JAVA_BYTECODE_DIR: securecode-bytecode
    SECURECODE_FINDSECBUGS_TOOL_ZIP: /opt/securecode/findsecbugs-cli-1.14.0.zip
```

Build-job должен существовать во всех событиях, в которых запускается этот job,
включая MR. Пути артефактов должны сохранять структуру каталога. Это дополнение
к инструкции [подключения GitLab](gitlab.md), а не самостоятельный pipeline.

Администратор runner заранее размещает официальный архив инструмента:

- [findsecbugs-cli-1.14.0.zip](https://github.com/find-sec-bugs/find-sec-bugs/releases/download/version-1.14.0/findsecbugs-cli-1.14.0.zip)
- SHA-256: `ff546e16e596ade5b6534a6da87881e569429bf46dfd8faed63ca63cdd69b4f8`

Адаптер проверяет SHA перед распаковкой. Образ JDK 21 закреплён digest в
`scripts/java_bytecode.py`; для полностью автономного runner его также нужно
предварительно загрузить. Сеть внутри анализатора выключена. Контейнер имеет
ограничения CPU/RAM/PID, read-only классы/инструменты и не получает Docker socket.

Для локального запуска используются `JAVA_BYTECODE_DIR` и `FINDSECBUGS_TOOL_ZIP`:

```bash
SOURCE_DIR=/path/to/checkout \
JAVA_BYTECODE_DIR=/path/to/checkout/securecode-bytecode \
FINDSECBUGS_TOOL_ZIP=/opt/securecode/findsecbugs-cli-1.14.0.zip \
SCAN_PROFILE=fast bash scripts/scan.sh
```

## Результат и ошибки

- Без каталога Java-артефактов: `not_configured`, число находок не определено.
- Для выбранного профиля без Java и без артефактов: `not_applicable`.
- При включённой проверке отсутствие классов, missing classes, ошибки XML,
  несовпадение числа обработанных классов, timeout и неверный SHA дают техническую ошибку.
- Только завершённый анализ даёт `complete` и число сигналов.

Находки попадают в `review.md`, `gate.md` и [общий JSON](normalized-results.md).
CI экспортирует очищенный `findsecbugs.json` с типом сигнала, приоритетом,
классом/методом и местом. Сообщения сканера и фрагменты кода не экспортируются.
Полный XML остаётся приватным в каталоге конкретного запуска.

В режиме `report` находки не блокируют pipeline; технические ошибки блокируют.
`high` учитывает FindSecBugs priority 1, `strict` — все его находки.
Приоритет инструмента не равен подтверждённому риску приложения.
Путь берётся из метаданных байткода и может требовать поиска в модуле.
Совпадения с Semgrep автоматически не объединяются.

Текущий импорт в DefectDojo остаётся для трёх прежних сканеров.
Новые результаты байткода доступны в артефактах CI и Markdown; отдельный импорт
и история FindSecBugs в DefectDojo пока не реализованы.

Проверено на двух собственных классах с javax/jakarta Servlet API. Это не
приёмка на реальном многомодульном промышленном проекте. Ограничения точности
описаны в [сравнении анализаторов](java-analyzer-comparison.md).
