# GitLab SAST Rules против Community: Java, 17.11.2026

**На этом benchmark замена Community на GitLab Rules не улучшила результат. Рабочий набор не переключён.**

## Что именно сравнили

- Community: текущий закреплённый Java-пакет, 118 загруженных правил; 109 применились к Java-исходникам.
- GitLab server Java: 98 Java-правил из опубликованного `sast-rules-v2.10.1.zip`. Выбраны `find_sec_bugs.yml`, Java-правила `find_sec_bugs_scala.yml`, `gitlab_ee_java.yml`, `gitlab_lgpl_cc_java.yml`. Android/MobSF исключён.
- GitLab MIT-only: 57 Java-правил из первых двух пакетов. Это поднабор с упрощённым лицензионным составом; не следует называть его всей доступной для бесплатного внутреннего использования частью.

Во всех запусках один и тот же Semgrep CE 1.184.0, 2 CPU/2 GiB, без сети, read-only исходники. Один benchmark commit `a452b3aafd232245d0753e54eb243d6651f8ef96`, одна разметка 2740 случаев. Все запуски просмотрели 2766 файлов и завершились без ошибок Semgrep.

Сравниваются **наборы правил на нашем движке**, а не готовый продукт GitLab SAST и не GitLab Advanced SAST. Исходник GitLab-анализатора `21b369a...` закрепляет правила 2.10.1 и Semgrep 1.185.0; мы сохранили CE 1.184.0 одинаковым для обеих сторон, чтобы сравнить правила. Исходники приложений не компилировались, зависимости не устанавливались.

## Все 2740 случаев / 11 категорий

| Набор | Найдено опасных | Пропущено опасных | Сигналы на безопасных по разметке | Безопасных без сигнала |
| --- | ---: | ---: | ---: | ---: |
| Community | 1248 | 167 | 552 | 773 |
| GitLab server Java, 98 правил | 908 | 507 | 557 | 768 |
| GitLab MIT-only, 57 правил | 716 | 699 | 406 | 919 |

Относительно Community полный GitLab server-набор нашёл на 340 опасных случаев меньше и отметил на 5 безопасных случаев больше. Меньшее число сигналов MIT-only сопровождается существенно меньшим покрытием: SQL/XPath/trust boundary/weak random в этой выборке не обнаружены.

Сигнал считается FP только при совпадении с ожидаемой категорией отрицательного benchmark-случая. Сопоставление CWE с категориями приближённое; это не официальный OWASP scorecard и не ручная проверка всех потенциальных проблем файла. Отдельная проблема вне разметки возможна.

## Разбивка по категориям

| Категория | Community TP / FN / FP | GitLab server TP / FN / FP | GitLab MIT-only TP / FN / FP |
| --- | --- | --- | --- |
| Команды ОС | 117 / 9 / 109 | 126 / 0 / 108 | 126 / 0 / 108 |
| Криптография | 130 / 0 / 0 | 130 / 0 / 27 | 130 / 0 / 27 |
| Хеши | 89 / 40 / 0 | 89 / 40 / 0 | 89 / 40 / 0 |
| LDAP | 26 / 1 / 28 | 26 / 1 / 28 | 26 / 1 / 28 |
| Path traversal | 120 / 13 / 106 | 131 / 2 / 124 | 127 / 6 / 119 |
| Secure cookie | 36 / 0 / 0 | 36 / 0 / 0 | 36 / 0 / 0 |
| SQL injection | 253 / 19 / 170 | 174 / 98 / 130 | 0 / 272 / 0 |
| Trust boundary | 43 / 40 / 18 | 0 / 83 / 0 | 0 / 83 / 0 |
| Случайные значения | 218 / 0 / 0 | 0 / 218 / 0 | 0 / 218 / 0 |
| XPath | 14 / 1 / 13 | 14 / 1 / 16 | 0 / 15 / 0 |
| XSS | 202 / 44 / 108 | 182 / 64 / 124 | 182 / 64 / 124 |

## Что шумит у GitLab

| Правило | TP | FP | Пример отрицательного benchmark-случая |
| --- | ---: | ---: | --- |
| `gitlab.lgpl-cc.java_inject_rule-SqlInjection` | 174 | 130 | `BenchmarkTest00105` |
| `gitlab.find_sec_bugs.XSS_REQUEST_PARAMETER_TO_SERVLET_WRITER-1` | 182 | 124 | `BenchmarkTest00147` |
| `gitlab.find_sec_bugs.PT_ABSOLUTE_PATH_TRAVERSAL-1` | 127 | 119 | `BenchmarkTest00063` |
| `gitlab.find_sec_bugs.COMMAND_INJECTION-1` | 126 | 108 | `BenchmarkTest00090` |
| `gitlab.lgpl-cc.java_file_rule-FilePathTraversalHttpServlet` | 120 | 106 | `BenchmarkTest00063` |
| `gitlab.find_sec_bugs.LDAP_INJECTION-1` | 26 | 28 | `BenchmarkTest00138` |
| `gitlab.find_sec_bugs.ECB_MODE-1` | 33 | 27 | `BenchmarkTest00059` |
| `gitlab.find_sec_bugs.CIPHER_INTEGRITY-1` | 105 | 27 | `BenchmarkTest00059` |
| `gitlab.lgpl-cc.java_xpathi_rule-XpathInjection` | 14 | 16 | `BenchmarkTest00520` |

В частности, GitLab всё ещё отмечает `BenchmarkTest00063`: в нём условие `(7*18)+106 > 200` всегда истинно и выбирает постоянную строку вместо пользовательского ввода. Этот пример был вручную просмотрен в предыдущем полном Community-прогоне. Изменение поставщика правил не устранило ошибку анализа ветвлений.

## Авторские тесты выпущенной версии

Из mappings версии 2.10.1 выбраны исходные 98 конфигураций Java, соответствующих проверенным пакетам. Исходные YAML и companion-примеры скопированы без изменений в приватный кеш, затем выполнен штатный `semgrep scan --test`.

**91 реальная проверка прошла, падений и ошибок конфигурации нет.** У 7 конфигураций `checks` пуст: companion-файлы есть, но некоторые являются TODO-заглушками. Они не засчитываются как успешно проверенное поведение.

- `java/crypto/rule-CipherIntegrity.yml` — нет выполненных checks.
- `java/crypto/rule-WeakTLSProtocolVersion.yml` — нет выполненных checks.
- `java/crypto/rule-CipherDESedeInsecure.yml` — нет выполненных checks.
- `java/crypto/rule-CipherDESInsecure.yml` — нет выполненных checks.
- `java/crypto/rule-CipherPaddingOracle.yml` — нет выполненных checks.
- `scala/xml/rule-XsltTransform.yml` — нет выполненных checks.
- `scala/cors/rule-PermissiveCORSInjection.yml` — нет выполненных checks.

Отсутствующий check не означает, что само правило плохо работает; это пробел тестовых доказательств. Для независимых результатов выше использован весь выпущенный Java-пакет.

## Лицензии и установка

Набор не имеет единой MIT-лицензии: корневые `find_sec_bugs*.yml` — MIT, `lgpl-cc/gitlab_lgpl_cc_java.yml` — LGPL 2.1 + Commons Clause, `gitlab/gitlab_ee_java.yml` — GitLab EE License. EE допускает development/testing без подписки, но production-использование имеет отдельные условия. EE-часть использована только в этом локальном тестировании. Пакеты и тексты LICENSE остались в ignored `reports/tool-cache/`.

Файл **`find_sec_bugs.yml` — это Semgrep-порт правил GitLab, не нативный SpotBugs + FindSecBugs по байткоду**. Этот эксперимент не измеряет качество нативного FindSecBugs.

## Воспроизведение

Пакет: `https://gitlab.com/api/v4/projects/27038823/packages/generic/sast-rules/v2.10.1/sast-rules-v2.10.1.zip`.
SHA-256: `68ae46c00ebf0ce5e29e443ecfb767a4f6ce5af24c231ff2a8a7ae4cea808c10`.
Исходный tag `v2.10.1`: `53bf5cf6df3c51b6c02110f5a638b5e6213666cd`.

Для server-запуска использованы четыре перечисленных `--config` из пакета, для MIT-only — первые два. Флаги: `scan --jobs 2 --disable-nosem --no-git-ignore --x-ignore-semgrepignore-files --metrics=off --disable-version-check --strict --json`. В `/src` read-only смонтирован `src/main/java` того же OWASP benchmark. Результаты подсчитаны существующим `scripts/compare_java_rules.py` по той же CWE-карте, что Community. Дубли одного случая не увеличивают TP/FP.

[JSON: все варианты, категории, правила и хеши](benchmarks/gitlab-vs-community-java-2026-11-17.json). Полные raw-артефакты: `reports/gitlab-java-evaluation-20261117/`.

## Решение

Не менять текущий набор на GitLab Rules только на основании имени поставщика. В этом измерении улучшения нет. Текущие правила, reviewed gate, исключения и GitLab snapshot не изменены. Для оценки другого движка требуется отдельное измерение; этот эксперимент не доказывает, что все продукты GitLab или все SAST-инструменты одинаковы.
