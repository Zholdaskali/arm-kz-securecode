# Локальные Java-правила SecureCode

Версия: 2.1.0. 20 правил, разработанных для этого проекта. Это не импорт полного набора Semgrep Community Rules.

Все правила включены по умолчанию в `rules/java-security.yaml`. Рекомендации для Markdown хранятся в `rules/catalog.json`; код и значения секретов в рекомендации не подставляются.

| ID | Проверка | CWE | Метод |
| --- | --- | --- | --- |
| java-insecure-md5 | MD5 для хеширования | CWE-327 | pattern |
| java-insecure-sha1 | SHA-1 для хеширования | CWE-327 | pattern |
| java-weak-cipher | Устаревший алгоритм шифрования | CWE-327 | pattern |
| java-ecb-cipher | ECB или неявный режим AES | CWE-327 | pattern |
| java-predictable-random | Некриптографический генератор случайных чисел | CWE-338 | pattern |
| java-native-deserialization | Нативная десериализация Java | CWE-502 | pattern |
| java-xxe-doctype-enabled | Разрешён DOCTYPE в XML-парсере | CWE-611 | pattern |
| java-xxe-external-entities | Разрешены внешние сущности XML | CWE-611 | pattern |
| java-tls-hostname-verification-disabled | Проверка имени TLS-сервера всегда успешна | CWE-295 | pattern |
| java-tls-trust-all-certificates | Пустая проверка сертификата сервера | CWE-295 | pattern |
| java-cookie-httponly-disabled | HttpOnly явно отключён у cookie | CWE-1004 | pattern |
| java-cookie-secure-disabled | Secure явно отключён у cookie | CWE-614 | pattern |
| java-spring-csrf-disabled | Защита CSRF отключена | CWE-352 | pattern |
| java-spring-cors-wildcard | CORS разрешает произвольный origin | CWE-942 | pattern |
| java-sql-request-input | Данные HTTP-запроса в SQL | CWE-89 | taint-intraprocedural |
| java-command-request-input | Данные HTTP-запроса в запуске процесса | CWE-78 | taint-intraprocedural |
| java-path-request-input | Данные HTTP-запроса в файловом пути | CWE-22 | taint-intraprocedural |
| java-ssrf-request-input | Данные HTTP-запроса в URL | CWE-918 | taint-intraprocedural |
| java-xss-request-input | Данные HTTP-запроса в ответе без явного экранирования | CWE-79 | taint-intraprocedural |
| java-weak-pbe | Устаревшая схема PBE | CWE-327 | pattern |

## Как интерпретировать

Каждое срабатывание — повод проверить место вручную. Например, Random может быть уместен для моделирования, CSRF может быть отключён в обоснованном stateless API, а URL может создаваться без сетевого запроса. Это отмечено в рекомендациях.

Пять правил taint-intraprocedural отслеживают поток из getParameter/getHeader/getQueryString внутри метода в конкретные API. Имена источников являются эвристикой: методы с такими именами могут принадлежать другому классу. SQL-приёмники включают JDBC, перечисленные JdbcTemplate-вызовы, NamedParameterJdbcTemplate.queryForList и EntityManager.createQuery/createNativeQuery (javax/jakarta). Другие API требуют отдельных примеров. Добавлены источники Spring @RequestParam/@RequestBody/@RequestHeader/@PathVariable для параметров методов. DTO-поля, дополнительные HTTP-клиенты, шаблонизаторы и потоки между методами/файлами полностью не покрыты.

Специальные санитайзеры приложения и библиотеки экранирования не моделируются. Правила path/SSRF отмечают создание пути/URL, а не доказанный доступ к файлу/сети. XML-правила ищут конкретное небезопасное включение опций; они не находят все случаи отсутствующей защиты. TLS-правила покрывают указанную lambda и пустой метод проверки; иные реализации требуют отдельных тестов.

Криптографические правила проверяют известные имена алгоритмов и могут не распознать динамическое вычисление имени. Проверки cookies ищут явное отключение флагов, а не их отсутствие. Наличие отрицательного теста не доказывает безопасность всего примера.

## Проверка качества

`python3 scripts/test_java_rules.py` запускает реальный Semgrep в Docker на аннотированных файлах tests/java-rules. Аннотации ruleid/ok задают ожидаемые ID и строки. Сравниваются все находки: пропуски, отрицательные примеры со срабатываниями и неаннотированные находки приводят к провалу теста. Код не собирается и не исполняется.

Текущий набор Java 3.2.0: 72 положительных и 37 отрицательных примеров. Это регрессионная проверка локальных шаблонов; Независимая проверка OWASP BenchmarkJava описана в [таблице покрытия](java-detection-coverage.md). Процент полноты обнаружения на реальном проекте не измерялся.

Новые правила добавляйте вместе с ID в catalog.json и парными тестами; обновляйте версию набора. Перед расширением проверяйте стоимость анализа и точность на реальных проектах.

Документация движка: [синтаксис правил](https://semgrep.dev/docs/writing-rules/pattern-syntax), [taint-анализ](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/overview).

## Регрессии после ревью

Добавлены lower-case MD5, Spring-аннотации (с аргументами и без), Runtime через
типизированную переменную, ProcessBuilder с несколькими аргументами и shell -c.
Правила cookie ограничены типами jakarta.servlet.http.Cookie/javax.servlet.http.Cookie;
одноимённый метод произвольного класса не должен срабатывать. Все эти случаи
включены в аннотированные примеры. Остальные ограничения выше остаются в силе.

## Версия 3.2.0

Добавлены типизированные JPA/NamedParameterJdbcTemplate-приёмники, источник
MultipartFile.getOriginalFilename, NIO Path.of/resolve и две формы CSRF method
reference. Параметризованные SQL/JPQL и серверные имена файлов включены в
отрицательные примеры. Для path-правила `.normalize()` не считается санитайзером:
проверки корня/принадлежности/симлинков и фактического доступа требуют контекста.
Отключение CSRF остаётся сигналом для проверки модели аутентификации, не
безусловным дефектом. [Измеренное покрытие](java-detection-coverage.md).
