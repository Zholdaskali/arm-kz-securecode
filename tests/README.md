# Проверки SecureCode

`python3 -m unittest discover -s tests` — регрессионный набор без запуска настоящих сканеров.

| Область | Примеры тестов |
|---|---|
| Структура/доставка | `test_package_structure.py`, `test_release_bundle.py` |
| Сканирование и scope | `test_scan_security.py`, `test_scan_sh.py`, `test_sast_scope.py` |
| Gate | `test_ci_gate.py`, `test_reviewed_gate.py`, `test_gate_exceptions.py` |
| Нормализация/разбор | `test_normalize_results.py`, `test_sast_lifecycle.py`, `test_finding_guidance.py` |
| Правила | `test_community_*.py`, `community-regressions/` |
| Отчёты | `test_render_report.py`, `test_project_assessment.py` |
| Интеграции | `test_dojo_*.py`, `test_ci_publish.py` |
| DAST | `test_dast.py` |

`live_*.py` требуют реального окружения и не входят в unittest discovery. Папки с Java/Python/JS-примерами — намеренные безопасные и опасные fixtures, их нельзя удалять как неиспользуемые production-файлы.

Старые импорты оставлены в части регрессий намеренно: они проверяют совместимость прежних script entrypoints. Новые тесты могут импортировать `securecode.<область>` напрямую.
