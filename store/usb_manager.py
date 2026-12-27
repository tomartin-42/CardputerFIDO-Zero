"""Consume a dedicated FIDO function provided by the operating system."""
import fcntl
import os
import stat
from contextlib import contextmanager
from pathlib import Path

GADGET = Path("/sys/kernel/config/usb_gadget/cardputerfido-store")
DEV = Path("/dev")
REPORT = bytes.fromhex(
    "06 d0 f1 09 01 a1 01 09 20 15 00 26 ff 00 75 08 "
    "95 40 81 02 09 21 15 00 26 ff 00 75 08 95 40 91 02 c0"
)


def device_number():
    fn = GADGET / "functions/hid.usb0"
    link = GADGET / "configs/c.1/hid.usb0"
    if (not (GADGET / "UDC").read_text().strip()
            or not link.is_symlink() or not link.samefile(fn)
            or (fn / "report_length").read_text().strip() != "64"
            or (fn / "report_desc").read_bytes() != REPORT):
        raise OSError("Dedicated FIDO interface unavailable")
    major, minor = (fn / "dev").read_text().strip().split(":")
    return os.makedev(int(major), int(minor))


def matches(info, number):
    return stat.S_ISCHR(info.st_mode) and info.st_rdev == number


@contextmanager
def USBManager():
    number = device_number()
    for path in DEV.glob("hidg[0-9]*"):
        if not path.name[4:].isdigit() or not matches(path.lstat(), number):
            continue
        fd = os.open(path, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if not matches(os.fstat(fd), number) or device_number() != number:
                raise OSError("FIDO interface changed")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield fd
        finally:
            os.close(fd)
        return
    raise OSError("FIDO device unavailable")


def available():
    try:
        with USBManager():
            return True
    except (OSError, ValueError, OverflowError):
        return False
