#!/bin/bash

set -euo pipefail

PACKAGES=(
    python3
    python3-numpy
    python3-pil
    python3-cryptography
    python3-cbor2
    python3-evdev
    fonts-dejavu-core
    kmod
    util-linux
    sudo
)

MODE="${1:---check}"

case "$MODE" in
    --check|--install|--dry-run)
        ;;
    *)
        echo "Usage: $0 [--check|--install|--dry-run]"
        exit 1
        ;;
esac

if [ "$#" -gt 1 ]; then
    exit 1
fi

MISSING=()

for package in "${PACKAGES[@]}"
do
    status="$(dpkg-query -W -f='${Status}' \
        "$package" 2>/dev/null || true)"

    if [ "$status" = "install ok installed" ]; then
        echo "OK: $package"
    else
        echo "MISSING: $package"
        MISSING+=("$package")
    fi
done

if [ "${#MISSING[@]}" -gt 0 ]; then
    case "$MODE" in
        --check)
            exit 1
            ;;

        --dry-run)
            printf 'Would install: %s\n' "${MISSING[@]}"
            exit 0
            ;;

        --install)
            if [ "$EUID" -ne 0 ]; then
                echo "Root privileges required"
                exit 1
            fi

            apt-get update

            apt-get install -y --no-install-recommends \
                "${MISSING[@]}"
            ;;
    esac
fi

/usr/bin/python3 - <<'PY'
import numpy
import PIL
import cryptography
import cbor2
import evdev

from PIL import ImageFont

ImageFont.truetype("DejaVuSans.ttf", 12)
ImageFont.truetype("DejaVuSans-Bold.ttf", 12)

print("PYTHON IMPORTS OK")
print("DISPLAY FONTS OK")
PY

echo "ALL DEPENDENCIES OK"
