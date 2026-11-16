# Metis + локальная Ollama: провайдер JSON Schema

Опциональный адаптер для Metis 2.0.0, исходники Arm commit
`a607518cf3baf35d5078e3eef826cc806a11fb78`. Стандартные Semgrep, Trivy и Gitleaks
не меняются; Metis не включён в обязательный CI gate.

## Исправление

Стандартный путь Metis запрашивает structured output через function calling.
В локальном пилоте модель нарушала схему или не возвращала parsed result.
Провайдер `ollama_local` использует Chat Completions с `response_format=json_schema`:
Ollama ограничивает форму ответа при генерации, затем Pydantic проверяет результат.
Навигационные tool calls остаются обычными tool calls. Исходники Arm не патчатся;
провайдер регистрируется отдельным пакетом через `metis.providers`.

Неверные типы, незавершённый ответ и ошибки модели не заменяются пустым списком
находок. Семантические проверки Metis, evidence/citations и его статусы ошибок
сохраняются. Параметры клиента: timeout 120 с, transport retries 0; внешний запуск
должен иметь общий timeout 600 с. Callbacks, metadata и tags сохраняются для
учёта токенов и трассировки.

Провайдер принимает только HTTP `/v1` на localhost, 127.0.0.1 или
host.docker.internal, без userinfo/query/fragment. Это ограничение конфигурации,
не firewall и не защита от prompt injection. Контейнер не получает Docker socket,
ключи SaaS, production credentials или посторонние каталоги.

## Сборка и контроль

Сначала должен быть собран базовый образ из предыдущего пилота.
Проверить его перед сборкой расширения:

```bash
test "$(docker image inspect securecode-metis:a607518 --format '{{.Id}}')" = \
  sha256:fe077ee7c3cca513c4a1fa7b241e13d6e0aaf233326ce9923445c9137f2759d9
docker build -t securecode-metis:ollama-schema-v2 integrations/metis-ollama
ollama create securecode-metis-qwen25-3b-16k -f integrations/metis-ollama/Modelfile
```

Провайдер проверен только с зафиксированными в протоколе версиями. Если base image
другой, сначала повторить контрактные и живые проверки, а не обходить test выше.
Зависимости Metis остаются в его Docker image; пакеты в macOS не устанавливаются.
Modelfile использует имеющиеся локальные веса Qwen2.5 3B. Это контрольная модель
эксперимента, не утверждённая production-модель. Лицензия весов — Qwen Research
License, отдельно от Apache-2.0 Metis.

Контракты без внешней сети, только HTTP-стенд внутри контейнера:

```bash
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --memory 2g --cpus 2 --pids-limit 256 \
  --tmpfs /tmp:rw,nosuid,size=128m -e HOME=/tmp \
  -v "$PWD/tests/metis_ollama_contracts.py:/tests/contracts.py:ro" \
  --entrypoint python securecode-metis:ollama-schema-v2 /tests/contracts.py
```

Живой контроль против локальной Ollama:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 2g --cpus 2 --pids-limit 256 --tmpfs /tmp:rw,nosuid,size=128m \
  -e HOME=/tmp -e ANONYMIZED_TELEMETRY=False -e SECURECODE_METIS_ADAPTER=1 \
  -v "$PWD/tests/live_metis_ollama.py:/tests/live.py:ro" \
  --entrypoint python securecode-metis:ollama-schema-v2 /tests/live.py
```

`tests/live_metis_ollama.py` и `tests/metis_ollama_contracts.py` намеренно не
импортируются обычным host unittest discovery: им нужны библиотеки закреплённого
Metis image. Основной набор запускается отдельно:
`python3 -m unittest discover -s tests -v`.

## Применение

В доверенном Metis YAML выбрать `llm_provider.name: ollama_local`.
[review.example.yaml](../integrations/metis-ollama/review.example.yaml) включает только review,
один worker, конечные лимиты и не включает индекс/embeddings/память/CodeGraph.
В примере model=SET_APPROVED_LOCAL_MODEL: намеренно нет автоматически выбранной
модели, не прошедшей проверку качества. Перед запуском требуется квалифицированная
локальная модель. Проверяемые исходники должны быть заранее подготовленным snapshot без секретов
и служебных каталогов; mount read-only. Writable state размещать отдельно в tmpfs,
экспорт и usage — в приватном writable `/out`, рабочий каталог также `/out`.

Успех формата JSON не подтверждает верность вывода модели. Результаты Metis остаются
рекомендациями для ручной проверки. Исходные SAST-предупреждения сохраняются;
`invalid` от модели не означает автоматическое закрытие находки или разрешение merge.

## Проверка доказательств после review

После любого review отдельно проверить, что модель действительно ссылается на
существующие строки snapshot:

```bash
python3 scripts/metis_evidence.py --report /path/to/review.sarif --source /path/to/snapshot
```

Проверка не меняет исходный SARIF. Она отклоняет unresolved/fuzzy anchors, неверные
координаты, отсутствие или несовпадение фрагмента с реальным диапазоном, выход за
snapshot и symlinks. Требуется exact anchor; проверка консервативна, включая отступы.
Проверяемый snapshot должен быть неизменным и соответствовать исходному commit.
Report limit 32 MiB, source file limit 2 MiB; превышение не выдаётся за успех.

Выход 2 и `status=needs_review` означает непроверенное доказательство; ошибка входа
также даёт выход 2. `evidence_checked` означает только совпадение ссылки с кодом.
`no_findings_reported` означает отсутствие находок в переданном документе, не
полноту анализа. Полнота сканирования требует отдельного execution/coverage контроля.
`security_verified` всегда false: соответствие строк не доказывает уязвимость.
Проверка относится к review SARIF с Metis anchors, не к произвольному SAST/triage.

В повторном пилоте Qwen2.5 3B review стал завершаться с exit 0 за 247,580 с,
но итоговая находка имела unresolved anchor и ссылку на строки 1–2, которые не
совпадали с процитированным кодом. Новый guard вернул `needs_review` и exit 2.
Это необходимое различие между выполненным запросом и пригодным доказательством.
Два triage-контроля тоже не дали подтверждённого решения: один execution_failure
из-за таймаута, второй validation_failure из-за ненаблюдавшейся ссылки.
Полные десять предупреждений на этой модели поэтому не запускались.

## Проверенные границы

На окончательном образе прошли 4 offline protocol tests и 2 живых contract tests
с Qwen2.5 3B. Qwen3.5 4B также прошла 2 live contract tests (3 коротких запроса,
4,341 с в прогретой среде) при `SECURECODE_METIS_REASONING_EFFORT=none`.
Основной unittest набор: 94 теста, включая 9 проверок evidence guard.

Qwen3.5:4b фактически использует safetensors / nvfp4 / MLX, metadata 4.5B,
num_ctx=16384; измеренное использование моделью около 4,2 GB. Полный review двух
файлов завершился exit 0 за259,948с, но обе итоговые находки имеют unresolved
anchors и несовпадающие snippets. Guard отклонил обе. Обновление маленькой модели
не установило пригодность самостоятельного security review.

Контракт формата не является проверкой смысловой точности. Автоматическое принятие
решений о безопасности/слиянии по этой связке не включено. Следующее расширение
должно сначала показать корректные доказательства и измеримые FP/FN на независимом
корпусе, с подходящей моделью/runtime. Бесконечно повышать timeout и скрывать ошибки
схемы или источника нельзя.

[Машинный протокол](benchmarks/metis-ollama-2026-11-16.json) сохраняет результаты
обеих моделей. Первоначальные неуспешные попытки находятся в отдельном
[первом протоколе](metis-pilot.md); они не перезаписаны успешными статусами JSON.

### Qwen3.5 triage: смысловой контроль провален

Два предупреждения обработаны технически успешно: exit 0, 87,049 с, обе оценки
`invalid`, обе с decision source `model` и проверенными Metis ссылками на исходник.
Но сверка с заранее сохранённым эталоном выявила **одно ошибочное отклонение
настоящей SQL-инъекции** в case01. Модель сослалась на ветвления из case03/case07,
которые не защищают отдельный метод case01. В её resolution chain одновременно
присутствовали противоречащие выводу рассуждения. Safe case07 отклонён правильно.

Следовательно, подтверждённое происхождение ссылки не подтверждает логику вывода.
Полная серия из десяти не запускалась после проваленного смыслового preflight.
Эту модель нельзя подключать для автоматического исключения SAST-находок.
Модельный `invalid` — предложение рецензенту, не основание закрытия DefectDojo finding.
Сырые SAST-данные и исходные результаты Metis сохраняются без правки.
