#!/bin/bash
set -euo pipefail

BASE="$(cd -- "$(dirname -- "$0")" && pwd -P)"

if [ "${1:-}" = "--recover" ]; then
    shift

    exec /usr/bin/python3 -I -B \
        "$BASE/maintenance.py" recover "$@"
fi

if [ "${1:-}" = "--list" ]; then
    shift

    exec /usr/bin/python3 -I -B \
        "$BASE/maintenance.py" list "$@"
fi

exec /usr/bin/python3 -I -B \
    "$BASE/maintenance.py" rollback "$@"
