#!/usr/bin/env python3

import argparse
import json
import os
import platform
import pwd
import re
import shutil
import stat
import subprocess
import sys

from pathlib import Path


PACKAGES = (
    "python3",
    "python3-numpy",
    "python3-pil",
    "python3-cryptography",
    "python3-cbor2",
    "python3-evdev",
    "fonts-dejavu-core",
    "kmod",
    "util-linux",
    "sudo"
)

BASE = Path("/sys/kernel/config/usb_gadget")
APPLAUNCH = Path("/usr/share/APPLaunch")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args):
    return subprocess.run(
        args,
        text=True,
        capture_output=True,
        check=True
    ).stdout.strip()


def read_os_release():
    result = {}

    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            result[key] = value.strip('"')

    return result


def detect_user(username=None):
    username = username or os.environ.get("SUDO_USER")

    require(
        username and username != "root",
        "Specify the APPLaunch user with --user"
    )

    user = pwd.getpwnam(username)

    require(user.pw_uid >= 1000, "Invalid APPLaunch user")

    require(
        re.fullmatch(r"[a-z_][a-z0-9_-]*", username),
        "Unsupported username"
    )

    require(
        Path(f"/run/user/{user.pw_uid}/bus").exists(),
        "User systemd session unavailable"
    )

    require(
        command(
            "systemctl", "--user",
            f"--machine={username}@.host",
            "show", "APPLaunch.service",
            "--property=LoadState",
            "--value"
        ) == "loaded",
        "APPLaunch service not found"
    )

    return {
        "username": username,
        "uid": user.pw_uid,
        "gid": user.pw_gid,
        "home": user.pw_dir
    }


def detect_usb():
    controllers = sorted(
        p.name for p in Path("/sys/class/udc").iterdir()
    )

    require(
        len(controllers) == 1,
        "Expected exactly one USB device controller"
    )

    udc = controllers[0]

    require(
        re.fullmatch(r"[a-zA-Z0-9_.-]+", udc),
        "Unsupported UDC name"
    )

    original = BASE / "cp0hid"

    require(original.is_dir(), "Original USB gadget missing")

    require(
        (original / "UDC").read_text().strip() == udc,
        "Original USB gadget is not active"
    )

    require(
        not (BASE / "cardputerfido").exists(),
        "FIDO gadget already exists"
    )

    for gadget in BASE.iterdir():
        if gadget != original:
            require(
                not (gadget / "UDC").read_text().strip(),
                f"Another USB gadget is active: {gadget.name}"
            )

    return {
        "udc": udc,
        "original_gadget": original.name
    }


def detect_keyboard():
    devices = []

    for path in Path("/sys/class/input").glob("event*"):
        name = path / "device/name"

        if name.exists() and name.read_text().strip() == "tca8418c":
            device = Path("/dev/input") / path.name

            if device.exists():
                devices.append(str(device))

    require(
        len(devices) == 1,
        "Expected exactly one Cardputer keyboard"
    )

    return devices[0]


def check_packages():
    missing = []

    for package in PACKAGES:
        result = subprocess.run(
            [
                "dpkg-query",
                "-W",
                "-f=${Status}",
                package
            ],
            capture_output=True,
            text=True
        )

        if (
            result.returncode != 0
            or result.stdout.strip() != "install ok installed"
        ):
            missing.append(package)

    return missing


def detect_system(username=None):
    require(os.geteuid() == 0, "Root privileges required")

    os_info = read_os_release()

    require(
        os_info.get("ID") == "debian"
        and os_info.get("VERSION_ID") == "13",
        "Only Debian 13 is currently supported"
    )

    require(
        platform.machine() == "aarch64",
        "ARM64 architecture required"
    )

    model = Path("/proc/device-tree/model").read_bytes()
    model = model.rstrip(b"\0").decode()

    require(
        model.startswith("Raspberry Pi Compute Module 0"),
        "Unsupported hardware model"
    )

    framebuffer = Path("/dev/fb_lcd")

    require(
        framebuffer.exists()
        and stat.S_ISCHR(framebuffer.stat().st_mode),
        "LCD framebuffer unavailable"
    )

    backlight = Path("/sys/class/backlight/backlight")

    for name in ("brightness", "max_brightness"):
        require(
            (backlight / name).exists(),
            "Backlight interface unavailable"
        )

    maximum = int(
        (backlight / "max_brightness").read_text()
    )

    require(
        maximum == 100,
        "Unsupported backlight brightness range"
    )

    for path in (
        APPLAUNCH / "applications",
        APPLAUNCH / "share/images"
    ):
        require(
            path.is_dir(),
            f"Missing APPLaunch directory: {path}"
        )

    free = shutil.disk_usage("/opt").free

    require(
        free >= 512 * 1024 * 1024,
        "Insufficient free storage"
    )

    return {
        "model": model,
        "os": os_info.get("PRETTY_NAME"),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "systemd": command("systemctl", "--version").splitlines()[0],
        "framebuffer": str(framebuffer),
        "backlight": str(backlight),
        "keyboard": detect_keyboard(),
        "usb": detect_usb(),
        "user": detect_user(username),
        "free_storage_mb": free // (1024 * 1024),
        "missing_packages": check_packages()
    }


def main():
    parser = argparse.ArgumentParser(
        description="CardputerFIDO system compatibility check"
    )

    parser.add_argument("--user")
    parser.add_argument("--json", action="store_true")

    args = parser.parse_args()

    try:
        result = detect_system(args.user)

    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))

    if not args.json:
        print()
        print("SYSTEM COMPATIBILITY CHECK OK")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
