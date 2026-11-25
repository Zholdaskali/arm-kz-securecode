# Java/Spring: проверенное обнаружение и ограничения

Дата: 13.11.2026. Каталог 3.2.0, Semgrep CE 1.184.0 с digest из Compose.
Java — 20 правил, весь каталог — 36. Проверяем исходники локальных учебных проектов,
приложения и их build scripts не исполняются. Результаты являются предположениями.

## 1. Расширенный собственный корпус

Добавлен `tests/java-rules/production-web.java`: 11 положительных и 10 отрицательных
примеров. До изменения правил 10 новых положительных случаев пропускались,
безопасные варианты не давали срабатываний. Исходный протокол сохранён локально:
`reports/java-rule-gap-baseline.md` (версия 3.1.0).

| Сценарий | До | После | Безопасный контроль |
| --- | --- | --- | --- |
| EntityManager.createNativeQuery, javax/jakarta | Пропуск 2 | Найдены 2 | Параметризованный native query |
| EntityManager.createQuery, javax/jakarta | Пропуск 2 | Найдены 2 | JPQL с setParameter |
| NamedParameterJdbcTemplate.queryForList | Пропуск 1 | Найден 1 | Именованный параметр вместо конкатенации |
| MultipartFile.getOriginalFilename → File | Пропуск 1 | Найден 1 | Серверное UUID-имя, клиентское имя только для отображения |
| HTTP-данные → Path.of / Path.resolve | Пропуск 2 | Найдены 2 | Константный путь без зависимости от входа |
| CSRF method reference, два configurer | Пропуск 2 | Найдены 2 | Customizer.withDefaults |
| HTTP-данные → ProcessBuilder shell | Уже находилось | Находится | Фиксированная команда без использования HTTP-входа |
| Одноимённые методы несвязанных типов | Срабатываний нет | Срабатываний нет | InternalName / InternalQuery |

Полный Java-корпус: **72 положительных / 37 отрицательных**, пропусков,
срабатываний на отрицательных и неожиданных находок нет. Суммарно по трём языкам:
**107 положительных / 72 отрицательных**. Это результат на размеченных примерах,
не общая оценка полноты или FP-rate production-кода.

Отдельно AST-анализ доступа к объектам:

- Воспроизведён пропуск `this.service`/`this.repository`; после исправления цепочка находится.
- Два ложных связывания локального receiver с одноимённым полем воспроизведены
  и устранены. Неоднозначность отражается в unresolved, а не объявляется безопасной.
- Проверки фактического child ID и parent-bound lookup не дают сигнала в отрицательных случаях.
- Это одна форма guard и один переход между методами. Произвольные проверки ролей,
  tenant isolation, бизнес-переходы и полный анализ наследования не реализованы.

## 2. Независимый OWASP BenchmarkJava

Проверен публичный учебный [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava),
commit **a452b3aafd232245d0753e54eb243d6651f8ef96**, разметка `expectedresults-1.2.csv`.
Код загружен в ignored `source/owasp-benchmark-java-a452b3a`, лицензия GPL v2 сохранена.
В репозиторий SecureCode исходники benchmark не копируются. Maven, приложение,
DAST, встроенный crawler и scorecard generator не запускались.

Сканер прочитал 2766 Java-файлов; все **2740 размеченных test cases** присутствуют
в `paths.scanned`, отсутствующих случаев нет, Semgrep errors пуст. Правила перед
этим прогоном зафиксированы; под номера BenchmarkTest не подгонялись.

Метод — **наше пофайловое сопоставление категорий, не официальный OWASP scorecard**:
из native findings берутся ID правила и имя файла BenchmarkTestNNNNN. Сигнал засчитывается
только для ожидаемой категории этого файла; несколько сигналов считаются одним.
Это не проверка конкретной строки/ветви и не доказательство эксплуатируемости.

| Категория CSV | Сигнал на положительном случае (TP) | Пропущен положительный (FN) | Сигнал на отрицательном (FP) | Отрицательный без сигнала (TN) |
| --- | ---: | ---: | ---: | ---: |
| SQL injection | 58 | 214 | 39 | 193 |
| Command injection | 23 | 103 | 16 | 109 |
| Path traversal | 28 | 105 | 18 | 117 |
| XSS | 53 | 193 | 21 | 188 |
| Hash | 28 | 101 | 0 | 107 |
| Crypto | 41 | 89 | 0 | 116 |
| Weak random | 193 | 25 | 0 | 275 |
| Secure cookie | 36 | 0 | 0 | 31 |

Ещё **220 случаев** LDAP/XPath/trust-boundary в трёх категориях текущими правилами
не покрываются; они **не засчитываются как TN или успех**. В поддержанных категориях
2520 случаев: 460 TP, 830 FN, 94 FP, 1136 TN по указанному методу.

Выборочный разбор подтверждает конкретные пробелы:

- `BenchmarkTest00018`: SQL получает значение через getHeaders → Enumeration.nextElement;
  источник getHeaders ещё не моделируется.
- `BenchmarkTest00001`: путь зависит от cookie из getCookies/getValue; servlet-cookie
  поток ещё не моделируется.
- `BenchmarkTest00191`: лишний SQL-сигнал при switch с вычисляемым константным выбором
  безопасной ветви. Для этого случая текущая модель не учитывает достаточную path sensitivity.

Таким образом, собственные зелёные регрессии **не подтверждают готовность к общему
блокирующему production-контролю**. Независимый корпус выявил и пропуски, и шум.
Следующая итерация — воспроизводить эти формы в собственных парных тестах, расширять
источники/потоки и повторять независимое измерение; не подавлять предупреждения по
именам benchmark-файлов. Специфические бизнес-правила остаются ручной/проектной проверкой.

[Машинный протокол с SHA и категориями](benchmarks/benchmark-java-3.2.0.json).
Приватный native JSON: `reports/benchmark-java-a452b3a/semgrep.json`.

## 3. Время и границы измерений

На текущем Mac/Docker, при прогретом образе:

- Один исходный Java-прогон: 3.4 с; после исправлений: 2.3 с в последнем полном self-test.
- Шесть сценариев трёх сканеров на ловушках/чистом fixture: 6.0 с, без последующих языковых регрессий.
- OWASP: 29.157 с, включая старт контейнера, только Semgrep, jobs=2.
- Полный unit suite после изменений: 82 теста прошли.

Это отдельные замеры, **не доказательство ускорения**: входы, прогрев и нагрузка
различаются. Полное время GitLab pipeline с Trivy/checkout/import здесь не измерялось.

## 4. Что требует ручной проверки

Контекст аутентификации при отключённом CSRF; фактические операции с файлом,
ограничение корнем, symlink и права; дополнительная авторизация в других слоях;
проектные санитайзеры; DTO/helpers и многошаговые потоки. Создание пути само по себе
не доказывает traversal. Неподдержанные случаи не объявляются безопасными.

Основания новых API-примеров:
[Spring CSRF](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html),
[MultipartFile: клиентское имя](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/multipart/MultipartFile.html).

## 5. Воспроизведение

Собственные проверки:

```bash
python3 scripts/test_java_rules.py
python3 scripts/self_test.py
python3 -m unittest discover -s tests -v
```

Независимый источник (новый каталог):

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/OWASP-Benchmark/BenchmarkJava.git source/owasp-benchmark-java-a452b3a
git -C source/owasp-benchmark-java-a452b3a fetch --depth 1 origin a452b3aafd232245d0753e54eb243d6651f8ef96
git -C source/owasp-benchmark-java-a452b3a checkout --detach a452b3aafd232245d0753e54eb243d6651f8ef96
git -C source/owasp-benchmark-java-a452b3a sparse-checkout set --no-cone /src/main/java/ /expectedresults-1.2.csv /LICENSE /README.md
umask 077
mkdir -p reports/benchmark-java-a452b3a
SOURCE_DIR="$PWD/source/owasp-benchmark-java-a452b3a/src/main/java" \
REPORTS_DIR="$PWD/reports/benchmark-java-a452b3a" \
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) \
docker compose run --rm -T --no-deps semgrep scan --jobs 2 \
  --config /rules/java-security.yaml --metrics=off --disable-version-check \
  --strict --json --output /reports/semgrep.json /src
```

Для пересчёта таблицы — из корня SecureCode после проверки native `errors=[]`:

```python
import csv, json
from pathlib import Path
raw = json.loads(Path('reports/benchmark-java-a452b3a/semgrep.json').read_text())
assert raw['errors'] == []
expected = {r[0]: (r[1], r[2] == 'true') for r in csv.reader(
    Path('source/owasp-benchmark-java-a452b3a/expectedresults-1.2.csv').read_text().splitlines())
    if r and not r[0].startswith('#')}
assert set(expected) <= {Path(p).stem for p in raw['paths']['scanned']}
mapping = {
    'java-sql-request-input': 'sqli', 'java-command-request-input': 'cmdi',
    'java-path-request-input': 'pathtraver', 'java-xss-request-input': 'xss',
    'java-insecure-md5': 'hash', 'java-insecure-sha1': 'hash',
    'java-weak-cipher': 'crypto', 'java-ecb-cipher': 'crypto', 'java-weak-pbe': 'crypto',
    'java-predictable-random': 'weakrand', 'java-cookie-secure-disabled': 'securecookie'}
assert set(mapping.values()) <= {category for category, _ in expected.values()}
hits = set()
for f in raw['results']:
    name = Path(f['path']).stem
    if name in expected and mapping.get(f['check_id'].split('.')[-1]) == expected[name][0]:
        hits.add(name)
for category in sorted(set(mapping.values())):
    positive = {n for n, (c, p) in expected.items() if c == category and p}
    negative = {n for n, (c, p) in expected.items() if c == category and not p}
    print(category, 'TP', len(positive & hits), 'FN', len(positive - hits),
          'FP', len(negative & hits), 'TN', len(negative - hits))
```

## Продолжение 16.11.2026

[Сравнены SpotBugs и Find Security Bugs](java-analyzer-comparison.md) на локальных
парных случаях. На этом наборе они не устранили ложные сигналы на безопасной
ветви и серверной cookie. Кандидат Semgrep с коллекциями HTTP-источников дал
+71 TP и +59 FP на том же независимом OWASP-корпусе и отклонён для включения
по умолчанию. Стабильные правила остаются 3.2.0. Протоколы и рабочий opt-in тест
сохранены; новые анализаторы в основной pipeline автоматически не добавлены.
