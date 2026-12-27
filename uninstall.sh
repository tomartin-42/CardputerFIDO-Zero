#!/bin/bash
set -euo pipefail

BASE="$(cd -- "$(dirname -- "$0")" && pwd -P)"

exec /usr/bin/python3 -I -B \
    "$BASE/maintenance.py" uninstall "$@"
