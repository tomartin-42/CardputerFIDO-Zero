#!/usr/bin/env python3

import fcntl
import os
import subprocess
import sys

from pathlib import Path

BASE = Path("/sys/kernel/config/usb_gadget")
ORIGINAL = BASE / "cp0hid"
FIDO = BASE / "cardputerfido"

UDC = "3f980000.usb"

STATE = Path(
    "/run/cardputerfido/original-udc"
)

APP_DIR = Path(__file__).resolve().parent


def get_udc(gadget):
    if not gadget.exists():
        return ""

    return (gadget / "UDC").read_text().strip()


def check_other_gadgets():
    for gadget in BASE.iterdir():
        if gadget not in (ORIGINAL, FIDO):
            if get_udc(gadget):
                raise RuntimeError(
                    "Another USB gadget is active"
                )


def prepare():
    if os.path.lexists(STATE):
        raise RuntimeError("Existing USB recovery state requires recovery")

    check_other_gadgets()

    if FIDO.exists():
        raise RuntimeError(
            "Existing FIDO gadget detected"
        )

    if get_udc(ORIGINAL) != UDC:
        raise RuntimeError(
            "Unexpected original USB state"
        )

    STATE.write_text(UDC)

    print("USB RECOVERY PREPARED", flush=True)


def recover():
    if not os.path.lexists(STATE):
        if FIDO.exists():
            raise RuntimeError("FIDO gadget exists without recovery state")
        print("No USB recovery state", flush=True)
        return

    original_udc = STATE.read_text().strip()

    if original_udc != UDC:
        raise RuntimeError("Invalid recovery state")

    check_other_gadgets()

    if FIDO.exists():
        subprocess.run(
            [
                "/usr/bin/bash",
                str(APP_DIR / "stop-usb.sh")
            ],
            check=True
        )

    if not ORIGINAL.exists():
        raise RuntimeError(
            "Original USB gadget missing"
        )

    current = get_udc(ORIGINAL)

    if not current:
        (ORIGINAL / "UDC").write_text(
            original_udc + "\n"
        )

    if get_udc(ORIGINAL) != original_udc:
        raise RuntimeError(
            "Original USB restoration failed"
        )

    STATE.unlink()

    print("USB RECOVERY OK", flush=True)


def main():
    fd = os.open(
        "/run/cardputerfido.lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600
    )

    try:
        fcntl.flock(
            fd, fcntl.LOCK_EX | fcntl.LOCK_NB
        )

        if sys.argv[1:] == ["prepare"]:
            prepare()
        elif sys.argv[1:] == ["recover"]:
            recover()
        else:
            raise RuntimeError("Invalid operation")

    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
