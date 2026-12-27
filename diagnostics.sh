#!/bin/bash

set -uo pipefail

PASS=0
FAIL=0

APP=/opt/cardputerfido
USB=/sys/kernel/config/usb_gadget

check() {
    local label="$1"
    shift

    if "$@" >/dev/null 2>&1; then
        printf '[OK] %s\n' "$label"
        PASS=$((PASS + 1))
    else
        printf '[FAIL] %s\n' "$label"
        FAIL=$((FAIL + 1))
    fi
}

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: Root privileges required"
    exit 1
fi

echo "========================================"
echo "       CardputerFIDO Diagnostics"
echo "========================================"

echo
echo "===== SYSTEM ====="

echo "Architecture: $(uname -m)"
echo "Kernel: $(uname -r)"
echo "Python: $(/usr/bin/python3 --version)"

check "ARM64 architecture" \
    test "$(uname -m)" = "aarch64"

check "Debian 13" \
    grep -qx 'VERSION_ID="13"' /etc/os-release

echo
echo "===== APPLICATION ====="

check "Application installed" \
    test -f "$APP/app.py"

if [ -f "$APP/version.py" ]; then
    cat "$APP/version.py"
fi

check "Application ownership" \
    test "$(stat -c '%u' "$APP" 2>/dev/null)" = "0"

check "Application permissions" \
    test "$(stat -c '%a' "$APP" 2>/dev/null)" = "755"

echo
echo "===== VAULT ====="

if [ -f "$APP/credentials.enc" ]; then
    echo "Encrypted vault: Present"

    check "Vault ownership" \
        test "$(stat -c '%u' "$APP/credentials.enc")" = "0"

    check "Vault permissions" \
        test "$(stat -c '%a' "$APP/credentials.enc")" = "600"
else
    echo "[INFO] Vault not created yet"
fi

echo
echo "===== DEPENDENCIES ====="

check "NumPy" /usr/bin/python3 -c 'import numpy'
check "Pillow" /usr/bin/python3 -c 'import PIL'
check "Cryptography" /usr/bin/python3 -c 'import cryptography'
check "CBOR" /usr/bin/python3 -c 'import cbor2'
check "Evdev" /usr/bin/python3 -c 'import evdev'

echo
echo "===== HARDWARE ====="

check "LCD framebuffer" test -c /dev/fb_lcd

check "Backlight interface" \
    test -f /sys/class/backlight/backlight/brightness

check "Physical keyboard" \
    grep -q 'tca8418c' /proc/bus/input/devices

echo
echo "===== USB ====="

check "Original USB gadget" test -d "$USB/cp0hid"

check "USB device controller" \
    test -n "$(ls -A /sys/class/udc 2>/dev/null)"

for gadget in "$USB"/*; do
    if [ -f "$gadget/UDC" ]; then
        controller="$(cat "$gadget/UDC")"

        echo "$(basename "$gadget"): ${controller:-unbound}"
    fi
done

echo
echo "===== INTEGRATION ====="

check "Systemd service" \
    test -f /etc/systemd/system/cardputerfido.service

check "Native launcher" \
    test -x /usr/local/bin/cardputerfido

check "Sudoers configuration" \
    visudo -cf /etc/sudoers.d/cardputerfido

check "APPLaunch desktop entry" \
    test -f /usr/share/APPLaunch/applications/cardputerfido.desktop

check "APPLaunch icon" \
    test -f /usr/share/APPLaunch/share/images/cardputerfido.png

echo
echo "===== SERVICE STATUS ====="

echo "CardputerFIDO: $(systemctl is-active cardputerfido.service)"

if [ -n "${SUDO_USER:-}" ]; then
    echo "APPLaunch: $(systemctl --user \
        --machine="${SUDO_USER}@.host" \
        is-active APPLaunch.service)"
fi

echo
echo "========================================"
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "========================================"

if [ "$FAIL" -eq 0 ]; then
    echo "DIAGNOSTICS OK"
    exit 0
fi

echo "DIAGNOSTICS FAILED"
exit 1
