#!/bin/bash

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: Root privileges required"
    exit 1
fi

BASE="$(cd -- "$(dirname -- "$0")" && pwd -P)"

exec /usr/bin/python3 -I -B \
    "$BASE/installer.py" "$@"
