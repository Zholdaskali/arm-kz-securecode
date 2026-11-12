#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LOCAL_UID="$(id -u)" LOCAL_GID="$(id -g)" REPORTS_DIR="$PWD/reports"
# Python уже входит в закреплённый образ Semgrep; на хосте он не требуется.
docker compose run --rm -T --no-deps --entrypoint python semgrep /scripts/validate_reports.py
