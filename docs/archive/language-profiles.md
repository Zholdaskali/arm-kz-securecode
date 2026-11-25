# Языковые профили SecureCode 3.3.0

Стандартный набор остаётся прежним: 36 правил. Добавлен отдельный opt-in
Java priority из двух правил SQL/shell; он заменяет стандартный Java-набор.
[Выбор профиля, gate и точечные решения тимлида](java-priority-and-decisions.md).

Автоматический выбор определяется по обычным файлам снимка. Языки, неподдержанные этим набором, не объявляются проверенными. Java остаётся приоритетом, Python и JS/TS — дополнительные локальные профили.

Языковой профиль (auto/java/python/javascript/typescript) не связан с fast/full: fast выбирает SAST+секреты, full дополнительно SCA.

| Профиль | Файлы | Правил | Положительных / отрицательных случаев |
| --- | --- | --- | --- |
| java | .java | 20 | 49 / 22 |
| python | .py | 8 | 11 / 11 |
| javascript (typescript — алиас) | .js, .jsx, .ts, .tsx, .mjs, .cjs | 8 | 24 / 24 |

В auto применяются все обнаруженные профили. Источники в .git/node_modules/.venv/venv/__pycache__/target/dist не используются для автоматического определения языка; эти каталоги могут содержать зависимости/сгенерированные файлы. Снимок для SCA при этом не обрезается по этому списку. Собственные .gitignore/.semgrepignore могут дополнительно уменьшить фактический SAST-анализ.

Если выбранный язык не имеет ни одного фактически просмотренного файла, весь запуск не считается успешным, даже когда другие языки просмотрены. Для проверки одной части монорепозитория задайте source-path/ SOURCE_DIR конкретного модуля или явно выберите профиль; исключённые языки отмечаются в Markdown.

## Python и JavaScript/TypeScript

| ID | Проверка | CWE | Метод |
| --- | --- | --- | --- |
| python-dynamic-evaluation | Выполнение строки как Python-кода | CWE-95 | pattern |
| python-pickle-deserialization | Десериализация pickle | CWE-502 | pattern |
| python-unsafe-yaml | Небезопасный YAML loader | CWE-502 | pattern |
| python-shell-enabled | Запуск процесса с shell=True | CWE-78 | pattern |
| python-tls-verification-disabled | Проверка TLS явно отключена | CWE-295 | pattern |
| python-weak-hash | Слабый хеш MD5/SHA-1 | CWE-327 | pattern |
| python-insecure-tempfile | Генерация имени временного файла без создания | CWE-377 | pattern |
| python-flask-sql-input | Данные Flask-запроса в SQL | CWE-89 | taint-intraprocedural |
| js-dynamic-evaluation | Выполнение JavaScript через eval | CWE-95 | pattern |
| js-dynamic-function | Создание функции из строки | CWE-95 | pattern |
| js-child-process-exec | Shell-команда через child_process.exec | CWE-78 | pattern |
| js-request-sql-input | Данные запроса в SQL query | CWE-89 | taint-intraprocedural |
| js-dom-html-input | Данные URL в innerHTML | CWE-79 | taint-intraprocedural |
| js-tls-verification-disabled | Проверка TLS отключена для Node.js | CWE-295 | pattern |
| js-weak-hash | Слабый хеш MD5/SHA-1 | CWE-327 | pattern |
| js-predictable-random | Некриптографическая случайность | CWE-338 | pattern |

Java-пакет и ограничения: [java-rules.md](java-rules.md). Java-правила не менялись относительно 2.1.0; общий каталог теперь имеет версию 3.0.0.

## Ограничения новых правил

- Python eval/exec, pickle, shell=True, временные файлы, слабые хеши и отключённый TLS — синтаксические сигналы для ручного разбора, не доказательство эксплуатации. yaml.load покрывает перечисленные loaders, не все варианты пользовательских конфигураций.
- Python SQL отслеживает Flask request.args/form.get → execute внутри метода; Django/FastAPI, SQLAlchemy, поля DTO и потоки между функциями не моделируются.
- JS/TS SQL использует эвристику req.query/req.body → db.query. DOM-правило ограничено URL search/hash → innerHTML; шаблонизаторы, React dangerouslySetInnerHTML и все виды очистки не покрываются.
- Node.js импорты child_process/crypto/https проверены на перечисленных CommonJS/ESM-вариантах, включая node: и aliases. Не все библиотеки запуска процессов и TLS-клиенты поддержаны.
- Math.random и слабые хеши могут быть допустимы вне задач защиты; статические доверенные eval/Function/shell-команды требуют оценки контекста.
- Нет независимого измерения precision/recall на реальных проектах. Демо — учебные примеры, а не завершённые Java/Python-пилоты.

## Команды

```bash
LANGUAGE_PROFILE=auto SOURCE_DIR=/path/to/monorepo bash scripts/scan.sh
python3 scripts/test_rules.py
python3 scripts/test_rules.py --language python
python3 scripts/test_rules.py --language javascript
```

Ни Maven, ни pip, ни npm, ни тестовый код приложения не запускаются. JSON и Markdown обрабатываются тем же валидатором и политиками CI. Выбранные языки, количество файлов по языкам, хеш каждого применённого файла правил и версия каталога записываются в run.json.

Источники синтаксиса движка: [Semgrep patterns](https://semgrep.dev/docs/writing-rules/pattern-syntax), [supported languages](https://semgrep.dev/docs/supported-languages). Локальные правила написаны для этого проекта; сторонний большой ruleset не импортировался.

## Расширение Java SQL в 3.1.0

Добавлены JDBC execute/executeUpdate с дополнительными аргументами,
executeLargeUpdate, addBatch, prepareCall; типизированный Spring JdbcTemplate:
query, queryForList, queryForObject, update и execute. Для SQL дополнительно
проверяются входы из CookieValue(...) и RequestPart(...). Текст SQL — taint sink;
значения, переданные отдельно через параметры статического SQL, не считаются
попаданием в текст SQL. Это анализ внутри метода; межметодные потоки, собственные
DAO-обёртки и другие источники требуют отдельного покрытия.

В production-sql.java добавлены 12 положительных и 5 безопасных примеров.
До изменения правила все 12 положительных примеров пропускались; после изменения
они обнаружены. Java-набор: 61 положительный и 27 отрицательных примеров.
Общий набор: 96 положительных и 62 отрицательных. Число правил остаётся 36:
изменилось покрытие существующего SQL-правила, а не число категорий.

Источники API: [Spring JdbcTemplate](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/jdbc/core/JdbcTemplate.html).
CWE-89 является технической классификацией; находка не подтверждает нарушение НПА РК.

## Расширение Java/Spring в 3.2.0

Воспроизведены и закрыты 10 пропусков в `production-web.java`: JPA/JPQL обоих
пространств имён, NamedParameterJdbcTemplate.queryForList, MultipartFile client
filename, Path.of/Path.resolve и CSRF method references. Добавлены безопасные
параметризованные/серверные варианты и одноимённые методы несвязанных классов.
Java: 72 положительных и 37 отрицательных; суммарно 107/72. Число правил — 36.
[Покрытие, исходный провал и ограничения](java-detection-coverage.md).
