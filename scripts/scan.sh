#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "Требуется Python 3.9+" >&2; exit 2; }
exec python3 scripts/run_scan.py
