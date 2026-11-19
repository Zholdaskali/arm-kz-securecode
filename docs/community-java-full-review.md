# Полная проверка Java Community Rules — 17.11.2026

Это исходный baseline до SQL-поправки. [Последующий результат: 552 -> 549](community-sql-constant-ternary-fix.md).

**Шум есть. Это свежий прогон всего подключённого Java-набора, а не шести кандидатов.**

Community commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, Semgrep CE 1.184.0. Загружены 118 правил Java-пакета (включая правила для конфигураций, XML и шаблонов). На Java-исходниках OWASP применились 109; остальные не объявляются независимо проверенными этим benchmark.

## Результаты на независимом наборе

OWASP Benchmark Java, commit `a452b3aafd232245d0753e54eb243d6651f8ef96`: 2740 размеченных случаев, 2766 просмотренных файлов, 0 ошибок Semgrep. Код не собирался, не запускался; зависимости не устанавливались.

| Результат | Случаев |
| --- | ---: |
| Опасный случай найден | 1248 |
| Опасный случай пропущен | 167 |
| Безопасный случай ошибочно отмечен | 552 |
| Безопасный случай без сигнала | 773 |

Из 1415 опасных найдено 1248 (88,2%). Из 1325 безопасных ошибочно отмечено 552 (41,7%). Это показатели конкретного benchmark, не вероятность ошибки на произвольном проде.

| Категория | Найдено опасных | Пропущено опасных | Ложные сигналы на безопасных | Безопасных без сигнала |
| --- | ---: | ---: | ---: | ---: |
| Команды ОС | 117 | 9 | 109 | 16 |
| Криптография | 130 | 0 | 0 | 116 |
| Слабые хеши | 89 | 40 | 0 | 107 |
| LDAP injection | 26 | 1 | 28 | 4 |
| Path traversal | 120 | 13 | 106 | 29 |
| Secure cookie | 36 | 0 | 0 | 31 |
| SQL injection | 253 | 19 | 170 | 62 |
| Trust boundary | 43 | 40 | 18 | 25 |
| Случайные значения | 218 | 0 | 0 | 275 |
| XPath injection | 14 | 1 | 13 | 7 |
| XSS | 202 | 44 | 108 | 101 |

Для прежнего сравнения по 8 общим категориям свежий прогон повторил TP=1165, FN=125, FP=493, TN=737. Здесь основной итог показан по всем 11 категориям, без исключения LDAP/XPath/trust boundary.

## Какие правила шумят

9 правил дали ложные сигналы в ожидаемой категории OWASP. Счётчики разных правил пересекаются: их нельзя складывать для получения общего FP.

| Правило | Найдено опасных | Отмечено безопасных | Пример безопасного случая |
| --- | ---: | ---: | --- |
| `lang.security.audit.sqli.tainted-sql-from-http-request` | 234 | 143 | `BenchmarkTest00104` |
| `lang.security.audit.xss.no-direct-response-writer` | 202 | 108 | `BenchmarkTest00281` |
| `lang.security.httpservlet-path-traversal` | 120 | 106 | `BenchmarkTest00063` |
| `lang.security.audit.tainted-cmd-from-http-request` | 112 | 96 | `BenchmarkTest00051` |
| `lang.security.audit.sqli.jdbc-sqli` | 97 | 81 | `BenchmarkTest00105` |
| `lang.security.audit.command-injection-process-builder` | 33 | 30 | `BenchmarkTest00051` |
| `lang.security.audit.tainted-ldapi-from-http-request` | 26 | 28 | `BenchmarkTest00138` |
| `lang.security.audit.tainted-session-from-http-request` | 43 | 18 | `BenchmarkTest00253` |
| `lang.security.audit.tainted-xpath-from-http-request` | 14 | 13 | `BenchmarkTest00117` |

## Конкретные ложные срабатывания

- `BenchmarkTest00104` (SQL): `num=86`, условие `(7*42)-num > 200` всегда истинно (208 > 200). В SQL передаётся константа `bar`, но правило сообщает tainted SQL.
- `BenchmarkTest00281` (XSS) и `BenchmarkTest00063` (path traversal): `num=106`, `(7*18)+num > 200` всегда истинно (232 > 200), выбирается константа. Сигналы на небезопасную передачу входа остаются.
- `BenchmarkTest00051` (command injection): helper `SeparateClassRequest.getTheValue` возвращает постоянную строку, а не пользовательский ввод. Правила command injection всё равно срабатывают.

Это ручная проверка приведённых примеров по исходникам и разметке, не ручная перепроверка всех 552 случаев.

## Тесты авторов правил

Штатный `semgrep scan --test` на upstream-примерах: **118/118 правил прошли**, 117 файлов конфигураций, 0 отсутствующих detection-тестов, 0 ошибок конфигураций. Проверены 462 ожидаемых положительных позиции; лишние сигналы в этих тестах также приводят к провалу. У 8 конфигураций нет отдельных autofix-тестов — это не отсутствие detection-теста.

Прохождение тестов авторов не отменяет 552 ложных сигналов на независимом наборе. Дополнительно ранее воспроизведены ложные сигналы JWT/TLS в наших контрпримерах ([протокол](java-reviewed-gate.md)); этих сценариев нет в разметке OWASP.

## Все 118 правил

«Нет оценённых срабатываний» не означает «правило не шумит». Для него отсутствуют совпадения в ожидаемой категории benchmark; нужны отдельные независимые случаи. Полнота и точность не измерены для всех Java-фреймворков и всех конструкций.

| Полный ID без префикса rules.community.java | Severity | Тест авторов | TP benchmark | FP benchmark | Оценённые срабатывания |
| --- | --- | --- | ---: | ---: | --- |
| `aws-lambda.security.tainted-sql-string` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `aws-lambda.security.tainted-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `java-jwt.security.audit.java-jwt-decode-without-verify` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `java-jwt.security.java-jwt-hardcoded-secret` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `java-jwt.security.java-jwt-none-alg` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jax-rs.security.default-resteasy-provider-abuse` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jax-rs.security.insecure-resteasy-deserialization` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jax-rs.security.jax-rs-path-traversal` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jboss.security.find-sql-string-concatenation` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jboss.security.seam-log-injection` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `jjwt.security.jjwt-none-alg` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.anonymous-ldap-bind` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.bad-hexa-conversion` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.blowfish-insufficient-key-size` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.cbc-padding-oracle` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.command-injection-formatted-runtime-call` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.command-injection-process-builder` | ERROR | ПРОШЁЛ | 33 | 30 | есть |
| `lang.security.audit.cookie-missing-httponly` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.cookie-missing-secure-flag` | WARNING | ПРОШЁЛ | 36 | 0 | есть |
| `lang.security.audit.crlf-injection-logs` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.des-is-deprecated` | WARNING | ПРОШЁЛ | 130 | 0 | есть |
| `lang.security.audit.crypto.desede-is-deprecated` | WARNING | ПРОШЁЛ | 130 | 0 | есть |
| `lang.security.audit.crypto.ecb-cipher` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.gcm-detection` | INFO | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.gcm-nonce-reuse` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.no-null-cipher` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.no-static-initialization-vector` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.rsa-no-padding` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.ssl.avoid-implementing-custom-digests` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.ssl.defaulthttpclient-is-deprecated` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.ssl.insecure-hostname-verifier` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.ssl.insecure-trust-manager` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.unencrypted-socket` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-aes-ecb` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-blowfish` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-default-aes` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-md5` | WARNING | ПРОШЁЛ | 28 | 0 | есть |
| `lang.security.audit.crypto.use-of-md5-digest-utils` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-rc2` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-rc4` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-sha1` | WARNING | ПРОШЁЛ | 61 | 0 | есть |
| `lang.security.audit.crypto.use-of-sha224` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.use-of-weak-rsa-key` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.crypto.weak-random` | WARNING | ПРОШЁЛ | 218 | 0 | есть |
| `lang.security.audit.dangerous-groovy-shell` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.el-injection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.formatted-sql-string` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.http-response-splitting` | INFO | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.insecure-smtp-connection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.java-reverse-shell` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.jdbc-sql-formatted-string` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.ldap-entry-poisoning` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.ldap-injection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.md5-used-as-password` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.object-deserialization` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.ognl-injection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.overly-permissive-file-permission` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.permissive-cors` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.script-engine-injection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.sqli.hibernate-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.sqli.jdbc-sqli` | WARNING | ПРОШЁЛ | 97 | 81 | есть |
| `lang.security.audit.sqli.jdo-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.sqli.jpa-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.sqli.tainted-sql-from-http-request` | WARNING | ПРОШЁЛ | 234 | 143 | есть |
| `lang.security.audit.sqli.turbine-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.sqli.vertx-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.tainted-cmd-from-http-request` | ERROR | ПРОШЁЛ | 112 | 96 | есть |
| `lang.security.audit.tainted-env-from-http-request` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.tainted-ldapi-from-http-request` | WARNING | ПРОШЁЛ | 26 | 28 | есть |
| `lang.security.audit.tainted-session-from-http-request` | WARNING | ПРОШЁЛ | 43 | 18 | есть |
| `lang.security.audit.tainted-xpath-from-http-request` | WARNING | ПРОШЁЛ | 14 | 13 | есть |
| `lang.security.audit.unsafe-reflection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.unvalidated-redirect` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.url-rewriting` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.weak-ssl-context` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xml-decoder` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xss.jsf.autoescape-disabled` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xss.jsp.no-scriptlets` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xss.jsp.use-escapexml` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xss.jsp.use-jstl-escaping` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xss.no-direct-response-writer` | WARNING | ПРОШЁЛ | 202 | 108 | есть |
| `lang.security.audit.xssrequestwrapper-is-insecure` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-false` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.documentbuilderfactory-external-general-entities-true` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.documentbuilderfactory-external-parameter-entities-true` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.saxparserfactory-disallow-doctype-decl-missing` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.audit.xxe.transformerfactory-dtds-not-disabled` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.do-privileged-use` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.httpservlet-path-traversal` | ERROR | ПРОШЁЛ | 120 | 106 | есть |
| `lang.security.insecure-jms-deserialization` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.jackson-unsafe-deserialization` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.java-pattern-from-string-parameter` | INFO | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.servletresponse-writer-xss` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.use-snakeyaml-constructor` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.xmlinputfactory-external-entities-enabled` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `lang.security.xmlinputfactory-possible-xxe` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `mongodb.security.injection.audit.mongodb-nosqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `rmi.security.server-dangerous-class-deserialization` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `rmi.security.server-dangerous-object-deserialization` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `servlets.security.cookie-issecure-false` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `servlets.security.cookie-setSecure` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `servlets.security.security-constraint-http-method` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spel-injection` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-actuator-dangerous-endpoints-enabled` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-actuator-dangerous-endpoints-enabled-yaml` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-actuator-fully-enabled` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-actuator-fully-enabled-yaml` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-csrf-disabled` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-jsp-eval` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-sqli` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.audit.spring-unvalidated-redirect` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.injection.tainted-file-path` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.injection.tainted-html-string` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.injection.tainted-sql-string` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.injection.tainted-system-command` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.injection.tainted-url-host` | ERROR | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |
| `spring.security.unrestricted-request-mapping` | WARNING | ПРОШЁЛ | 0 | 0 | нет — точность не установлена |

## Воспроизведение

После установки закреплённых правил:

```bash
SOURCE_DIR="$PWD/source/owasp-benchmark-java-a452b3a/src/main/java" \
REPORTS_DIR="$PWD/reports/community-java-full-20261117" \
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) \
docker compose run --rm -T --no-deps semgrep scan --jobs 2 \
  --config /rules/community/java --disable-nosem --no-git-ignore \
  --x-ignore-semgrepignore-files --metrics=off --disable-version-check \
  --strict --json --output /reports/semgrep.json /src
```

Для штатных тестов авторов использован `semgrep scan --test --config /rules --json /upstream`; в `/rules` read-only смонтирован `rules/community/java`, в `/upstream` — Java-каталог закреплённого upstream. Тестирование исправлений выполняется Semgrep во временных копиях; исходный checkout не изменён.

Методика подсчёта: существующие `expected_cases`, `categories`, `measure` из `scripts/compare_java_rules.py`. Считается один результат на файл и ожидаемую категорию, а не количество дублей. Сопоставление по CWE приближённое; это не официальный OWASP scorecard.

[JSON по всем правилам, случаям и хешам](benchmarks/community-java-full-2026-11-17.json). Полные приватные JSON сканера и upstream-тестов: `reports/community-java-full-20261117/`.

**Вывод:** Java Community расширяет обнаружение, но весь набор нельзя считать малошумным и автоматически блокировать по любому ERROR. Отчётный запуск оставляем широким; политику обязательного merge gate оцениваем отдельно.
