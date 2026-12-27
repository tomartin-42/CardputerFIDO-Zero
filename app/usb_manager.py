import os
import re
import time
import subprocess

from pathlib import Path

BASE = Path("/sys/kernel/config/usb_gadget")
ORIGINAL = BASE / "cp0hid"
FIDO = BASE / "cardputerfido"

APP_DIR = Path(__file__).resolve().parent

UDC = "3f980000.usb"
USB_ID = ""


class USBManager:

    def __init__(self):
        self.original_udc = None
        self.device = None
        self.owns_fido = False

    def get_udc(self, gadget):
        if not gadget.exists():
            return ""

        return (gadget / "UDC").read_text().strip()

    def unbind(self, gadget):
        if self.get_udc(gadget):
            (gadget / "UDC").write_text("\n")

    def get_hid_devices(self):
        return set(Path("/dev").glob("hidg*"))

    def start(self):
        if os.geteuid() != 0:
            raise PermissionError("Root privileges required")

        if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", USB_ID) or USB_ID[:4] in ("0000", "ffff"):
            raise RuntimeError("USB VID:PID not configured")

        self.original_udc = self.get_udc(ORIGINAL)

        for gadget in BASE.iterdir():
            if gadget not in (ORIGINAL, FIDO):
                if self.get_udc(gadget):
                    raise RuntimeError(
                        "Another USB gadget is active"
                    )

        try:
            self.unbind(ORIGINAL)

            self.owns_fido = True

            if FIDO.exists():
                self.unbind(FIDO)

                subprocess.run(
                    ["bash", str(APP_DIR / "stop-usb.sh")],
                    check=True
                )

            previous = self.get_hid_devices()

            subprocess.run(
                ["bash", str(APP_DIR / "setup-usb.sh"), USB_ID],
                check=True
            )

            deadline = time.monotonic() + 5

            while time.monotonic() < deadline:
                devices = self.get_hid_devices() - previous

                if len(devices) == 1:
                    self.device = str(next(iter(devices)))

                    print(
                        "FIDO HID:", self.device,
                        flush=True
                    )

                    return self.device

                time.sleep(0.1)

            raise RuntimeError(
                "Unable to identify FIDO interface"
            )

        except BaseException:
            self.stop()
            raise

    def stop(self):
        try:
            if self.owns_fido and FIDO.exists():
                self.unbind(FIDO)

                subprocess.run(
                    ["bash", str(APP_DIR / "stop-usb.sh")],
                    check=True
                )

        finally:
            self.device = None
            self.owns_fido = False

            if self.original_udc and ORIGINAL.exists():
                if not self.get_udc(ORIGINAL):
                    (ORIGINAL / "UDC").write_text(
                        self.original_udc + "\n"
                    )

                if self.get_udc(ORIGINAL) != self.original_udc:
                    raise RuntimeError("Original USB restoration failed")

                print("Original USB restored", flush=True)

                self.original_udc = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc_value, traceback):
        self.stop()
