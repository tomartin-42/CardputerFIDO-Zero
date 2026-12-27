#!/bin/bash
set -euo pipefail

G=/sys/kernel/config/usb_gadget/cardputerfido

[ -d "$G" ] || exit 0

if [ -n "$(cat "$G/UDC")" ]; then
    printf '\n' > "$G/UDC"
fi

remove_directory() {
    if [ -d "$1" ]; then
        rmdir "$1"
    fi
}

if [ -L "$G/configs/c.1/hid.usb0" ]; then
    rm "$G/configs/c.1/hid.usb0"
fi

remove_directory "$G/functions/hid.usb0"
remove_directory "$G/configs/c.1/strings/0x409"
remove_directory "$G/configs/c.1"
remove_directory "$G/strings/0x409"
remove_directory "$G"

echo "CardputerFIDO USB disabled"
