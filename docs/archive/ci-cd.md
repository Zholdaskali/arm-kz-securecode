# CI приложений: GitHub и GitLab

Для GitLab используйте [отдельную инструкцию](gitlab.md) и готовый шаблон
ci/gitlab/application.gitlab-ci.yml. Для GitHub готовый caller находится в
ci/github/application-security.yml. Оба варианта проверяют текущий checkout
любого подключённого проекта Java/Python/JS/TS; конкретная ссылка на приложение для создания
шаблонов не требуется. Ниже — детали GitHub Actions.


## Два контура

1. **Разработка самого SecureCode**: ci.yml проверяет unit-тесты, регрессии трёх
   сканеров и жизненный цикл demo-сканирования на PR в main, push в main и merge queue.
2. **Проверка приложений Java/Python/JS/TS**: reusable workflow securecode-scan.yml вызывается
   из репозитория приложения. Он получает код caller, отдельно получает доверенный
   SecureCode на том же commit, что и вызванный workflow, и сканирует приложение
   без его сборки/исполнения. Приложение не должно копировать инструменты внутрь себя.

Workflow работает на GitHub.com, ubuntu-24.04, Python 3.12 и Docker. Checkout
сканера использует job.workflow_repository/job.workflow_sha: новые контексты
GitHub.com, отсутствующие на GitHub Enterprise Server. Для GHES потребуется
вариант с явно закреплёнными repository/ref.

## Перед попаданием в main

Обычный путь: feature-ветка → Pull Request → проверки → ручное ревью → merge.
Прямой push в main сам по себе не запрещается наличием YAML. Чтобы закрыть обход,
в Settings → Rules → Rulesets создайте правило для main:

- Require a pull request before merging.
- Require at least one approval (если в проекте есть второй участник).
- Require status checks to pass: Unit tests, Scanner self-tests и job сканирования внутри Demo scan lifecycle.
- При необходимости Require branches to be up to date / merge queue.
- Ограничьте bypass, прямые push и force push; отдельно защитите изменения
  .github/workflows, правил и политики ревью ответственными участниками команды.

Точные названия checks выбирайте из результатов первого реального Actions-запуска.
Для приложения обязательным выбирается check job `SecureCode scan`, с именем
вызывающего job в интерфейсе. Не требуйте ночной check для PR: он относится к main.
Настройки защиты ветки не меняются этими workflow и требуют прав владельца/администратора.

## Подключение приложения

В репозитории приложения добавьте .github/workflows/security.yml. Замените COMMIT_SHA
на полный 40-символьный SHA проверенной версии SecureCode; теги main/latest
для обязательного контроля не используйте.

```yaml
name: Application security
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
  schedule:
    - cron: '17 22 * * *'
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: security-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  securecode:
    uses: Zholdaskali/arm-kz-securecode/.github/workflows/securecode-scan.yml@COMMIT_SHA
    with:
      source-path: '.'
      scan-profile: ${{ github.event_name == 'pull_request' && 'fast' || 'full' }}
      gate-mode: report
```

source-path — каталог внутри checkout приложения, например backend. Выход за
пределы checkout не допускается. Для PR checkout по умолчанию проверяет merge ref;
ночью и на push проверяется соответствующее состояние основной ветки. В main
периодически выполняется полный анализ, поэтому новые CVE могут появиться даже
при неизменившемся коде. База Trivy обновляется штатно; первые запуски без кеша дольше.

Для закрытого проекта проверьте доступность reusable workflow и разрешения Actions
в организации. Не передавайте secrets: inherit: для этой интеграции секреты не нужны.
Не используйте pull_request_target для запуска кода из PR. Тесты самого SecureCode
исполняются только на одноразовых GitHub-hosted runners с read-only GITHUB_TOKEN;
проверяемое приложение не исполняется. Не запускайте непроверенные fork PR
на постоянном self-hosted runner с доступом к внутренней сети/секретам.

## Политика результатов

| Режим | Когда проверка не проходит |
| --- | --- |
| report | Технический сбой, неполный/невалидный отчёт, нулевое покрытие Semgrep |
| high | То же + Semgrep ERROR, Trivy HIGH/CRITICAL, любая находка Gitleaks |
| strict | То же + любая находка, включая INFO |

Стартовый режим report позволяет собрать и разобрать шум. Текущие 36 локальных
Semgrep-правил имеют WARNING/INFO, поэтому high не блокирует их срабатывания.
Переход на high/strict — отдельное решение после калибровки правил и процесса
разбора ложных срабатываний. Срабатывание остаётся предположением, даже когда
автоматический порог требует ручного разбора. Выбор режима в защищённом workflow
не следует отдавать автору проверяемого PR через пользовательский ввод.
Никакие исключения/allowlist для реальных секретов автоматически не создаются.

Вызов локально:

```bash
bash scripts/scan.sh
python3 scripts/ci_gate.py --mode report
```

Код gate: 0 — политика пройдена; 1 — порог превышен; 2 — техническая ошибка.
Обычный scan.sh по-прежнему отличает технический успех от наличия находок.

## Ночь и отчёты

nightly.yml запускается ежедневно в 03:17 Asia/Almaty (22:17 UTC предыдущего дня)
и вручную через Actions → SecureCode nightly → Run workflow. Schedule запускается
с основной ветки и может задерживаться на стороне GitHub; это не точный таймер.
Сейчас nightly этого репозитория проверяет регрессии и **учебный java-demo**.
Реальное приложение будет проверяться ночью после подключения workflow в его репозитории.

После запуска откройте Actions → конкретный run → Job summary / Artifacts:

- review.md — предположения по файлам/строкам;
- gate.md — только счётчики и результат политики;
- run.json — источник, snapshot hash, версии/статусы инструментов;
- controls-kz.md/json — черновые нормативные связи, все требуют эксперта;
- coverage.md и summary.md — результаты регрессионных тестов платформы.

Срок хранения артефактов — 7 дней. Сырые JSON сканеров, снимки и stdout/stderr
не загружаются. Отчёты могут раскрывать пути и детали проекта: в публичном
репозитории не считайте Actions artifacts приватным хранилищем. Для закрытого
кода используйте разрешённую приватную инфраструктуру; GitHub-hosted runner
получает исходники. Никакие внешние AI API и платные анализаторы не подключены.

Ночной отчёт — автоматический AppSec-анализ, а не полное ревью логики, архитектуры
и бизнес-правил. Комментарии в PR, issues, Slack или email workflow не отправляют.
Уведомления о сбоях можно настроить штатными настройками GitHub Actions.

## Связь с CD

Job deploy в pipeline приложения должен зависеть от security job через needs.
Не выдавайте права развёртывания самому job сканирования. Для реального CD также
нужны тесты приложения, защита environments и управление секретами; в SecureCode
никакое развёртывание автоматически не добавляется.

## Проверки конфигурации

До публикации проверяются unit-тесты CI gate, локальный scan + gate и YAML.
Первый запуск Actions проверит Linux, загрузку образов и сами GitHub-контексты;
локальная проверка не заменяет этот запуск. Отсутствие обязательных checks в
ruleset означает, что пользователь всё ещё может слить PR при упавшем workflow.

Официальные источники: [reusable workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows),
[job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context),
[schedule](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule),
[защита веток](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).

## Профили и базовый контекст

GitLab/on-premise — базовый вариант платформы; GitHub — адаптер и площадка проверки
самого инструмента. Ссылку на конкретное приложение не нужно зашивать в SecureCode:
оба адаптера берут checkout из текущего CI job. PR/MR используют fast (Semgrep/Gitleaks),
main/расписание — full (все три). Ночной запуск добавлен по уточнению пользователя
вместо первоначальной еженедельной периодичности. Перед релизом вызывайте full
на конкретном теге/commit и сохраняйте его run.json.

DefectDojo OSS подключён: штатные импортеры, дедупликация и история проверены
на двух синтетических Java/Python-репозиториях. GitLab-шаблон поддерживает
опциональную публикацию на защищённых ветках. [Запуск и права](defectdojo.md).
Экспертная нормативная матрица и промышленная приёмка остаются открытыми.
Ни один успешный CI run не подтверждает юридическое соответствие.

Reusable workflow принимает language-profile: auto (по умолчанию), java, python,
javascript, typescript. Смешанные репозитории проверяются всеми обнаруженными
профилями; состав сканеров по-прежнему определяется scan-profile: fast/full.
