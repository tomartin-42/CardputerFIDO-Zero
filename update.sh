#!/bin/bash
set -euo pipefail

BASE="$(cd -- "$(dirname -- "$0")" && pwd -P)"

exec "$BASE/install.sh" --upgrade "$@"
