
#!/bin/bash
set -euo pipefail

if [[ $# != 1 || ! ${1-} =~ ^[0-9a-f]{4}:[0-9a-f]{4}$ || ${1-} == 0000:* || ${1-} == ffff:* ]]; then
    echo "ERROR: Expected a configured USB VID:PID" >&2
    exit 1
fi

BASE=/sys/kernel/config/usb_gadget
G="$BASE/cardputerfido"
UDC="3f980000.usb"

modprobe libcomposite
modprobe usb_f_hid

if ! mountpoint -q /sys/kernel/config; then
    mount -t configfs none /sys/kernel/config
fi

# Avoid interfering with other USB devices.
for f in "$BASE"/*/UDC; do
    [ -f "$f" ] || continue
    if [ -n "$(cat "$f")" ]; then
        echo "ERROR: A USB gadget is already active: $f"
        exit 1
    fi
done

if [ -e "$G" ]; then
    echo "ERROR: CardputerFIDO already exists."
    exit 1
fi

mkdir "$G"
cd "$G"

echo "0x${1%:*}" > idVendor
echo "0x${1#*:}" > idProduct
echo 0x0100 > bcdDevice
echo 0x0200 > bcdUSB

# Device identification
mkdir -p strings/0x409
echo "CPFIDO0001" > strings/0x409/serialnumber
echo "CardputerFIDO" > strings/0x409/manufacturer
echo "Cardputer FIDO Security Key" > strings/0x409/product

# USB configuration
mkdir -p configs/c.1/strings/0x409
echo "FIDO HID" > configs/c.1/strings/0x409/configuration
echo 250 > configs/c.1/MaxPower

# FIDO HID interface
mkdir -p functions/hid.usb0
echo 0 > functions/hid.usb0/protocol
echo 0 > functions/hid.usb0/subclass
echo 64 > functions/hid.usb0/report_length

# FIDO HID report descriptor
python3 - <<'DESC'
from pathlib import Path

descriptor = bytes.fromhex(
    "06 d0 f1 09 01 a1 01 09 "
    "20 15 00 26 ff 00 75 08 "
    "95 40 81 02 09 21 15 00 "
    "26 ff 00 75 08 95 40 91 "
    "02 c0"
)

p = Path("functions/hid.usb0/report_desc")
p.write_bytes(descriptor)

assert p.read_bytes() == descriptor
print("FIDO binary descriptor OK")
DESC

ln -s functions/hid.usb0 configs/c.1/

# Enable the USB device.
echo "$UDC" > UDC

echo "CardputerFIDO USB enabled"
ls -l /dev/hidg*
