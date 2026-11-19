#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# OpenGrep runtime is a static binary image; validation uses required host Python.
exec python3 scripts/validate_reports.py --reports "${REPORTS_DIR:-$PWD/reports}"
