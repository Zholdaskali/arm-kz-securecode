#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode="${SCAN_MODE:-parallel}"
case "$mode" in
  parallel|sequential) ;;
  *) echo "SCAN_MODE должен быть parallel или sequential" >&2; exit 2 ;;
esac
SECONDS=0
command -v docker >/dev/null || { echo "Docker не установлен" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker недоступен. Запустите Docker Desktop и проверьте права." >&2; exit 1; }
docker compose version >/dev/null
export LOCAL_UID="$(id -u)" LOCAL_GID="$(id -g)"
umask 077
mkdir -p reports
# Атомарное создание каталога защищает от параллельного запуска.
mkdir reports/.scan-lock 2>/dev/null || { echo "Сканирование уже запущено (reports/.scan-lock)" >&2; exit 1; }
pids=()
job_count=0
cleanup() {
  local i
  # Не освобождаем блокировку, пока фоновые клиенты Docker не завершились.
  for ((i=0; i<job_count; i++)); do
    wait "${pids[$i]}" 2>/dev/null || true
  done
  rmdir reports/.scan-lock
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export REPORTS_DIR="$PWD/reports"
docker compose config --quiet
# Удаляем только старые отчёты: сбой не должен выглядеть как успех прошлого запуска.
for name in semgrep trivy gitleaks; do
  rm -f "reports/$name.json"
done
rm -f reports/review.md
failed=0
names=(semgrep trivy gitleaks)
pids=()
check_status() {
  local name="$1" rc="$2"
  if [[ "$rc" != 0 && !( "$name" == gitleaks && "$rc" == 10 ) ]]; then
    echo "$name: техническая ошибка (код $rc)" >&2
    failed=1
  fi
}
echo "Режим: $mode"
for name in "${names[@]}"; do
  echo "Запуск ${name}…"
  # Разные JSON; в консоль не попадают фрагменты кода и секреты.
  if [[ "$mode" == parallel ]]; then
    docker compose run --rm -T --no-deps "$name" >/dev/null 2>&1 &
    pids+=("$!")
    job_count=$((job_count + 1))
  else
    rc=0
    docker compose run --rm -T --no-deps "$name" >/dev/null 2>&1 || rc=$?
    check_status "$name" "$rc"
  fi
done
if [[ "$mode" == parallel ]]; then
  # Обязательно ждём всех, даже если один сканер упал.
  for i in 0 1 2; do
    rc=0
    wait "${pids[$i]}" || rc=$?
    check_status "${names[$i]}" "$rc"
  done
fi
bash scripts/validate-reports.sh || failed=1
set --
if [[ "$failed" != 0 ]]; then
  set -- --technical-failure
fi
docker compose run --rm -T --no-deps --entrypoint python semgrep /scripts/render_report.py "$@" || failed=1
if [[ -f reports/review.md ]]; then
  echo "Рекомендации для ручной проверки: reports/review.md"
fi
chmod 600 reports/*.json 2>/dev/null || true
echo "Время проверки: ${SECONDS} с ($mode)"
exit "$failed"
