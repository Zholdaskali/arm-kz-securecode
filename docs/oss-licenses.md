# Реестр лицензий основных компонентов

Проверка 13.11.2026: исходные тексты лицензий закреплённых компонентов.
Это реестр верхнего уровня, не полный лицензионный аудит всех пакетов образов.
Новые версии и состав образов требуют повторной проверки.

| Компонент | Версия | Лицензия / первоисточник |
| --- | --- | --- |
| Semgrep CE | 1.184.0 | [LGPL 2.1, LICENSE](https://github.com/semgrep/semgrep/blob/v1.184.0/LICENSE) |
| Trivy | 0.69.3 | [Apache 2.0](https://github.com/aquasecurity/trivy/blob/v0.69.3/LICENSE) |
| Gitleaks CLI | 8.30.0 | [MIT](https://github.com/gitleaks/gitleaks/blob/v8.30.0/LICENSE) |
| DefectDojo OSS | 3.5.102 | [BSD 3-Clause](https://github.com/DefectDojo/django-DefectDojo/blob/4b6bac70af552f0d09c5285377c1d6c03b051568/LICENSE.md), проверен текст в checkout upstream |
| PostgreSQL | 18.6 | [PostgreSQL License](https://www.postgresql.org/about/licence/) |
| Valkey | 9.1.2 | [BSD 3-Clause, оба notice](https://github.com/valkey-io/valkey/blob/9.1.2/COPYING) |

Образы содержат дополнительные компоненты ОС, Python и nginx с собственными
лицензиями и notices; перед поставкой нужен полный SBOM и проверка их состава.
GitLab CE, Runner, Docker Desktop/Engine и JDK относятся к инфраструктуре:
их условия использования проверяются отдельно для выбранной организации и
дистрибутива. Лицензия CLI не означает ту же лицензию коммерческих сервисов,
Actions, Pro-функций или чужих наборов правил.

В проекте используются локальные правила, не загружается сторонний набор
`p/default`. Исходники сканеров не изменяются и не встраиваются в Python-модуль;
они запускаются отдельными контейнерами. При передаче образов/исходников
сохраняйте соответствующие LICENSE/NOTICE и проверяйте условия каждого
компонента, включая LGPL. Условия распространения самого SecureCode владелец
должен определить отдельно; этот реестр не назначает ему лицензию.
