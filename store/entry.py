"""Unprivileged entry point for the Cardputer Zero store package."""
import fcntl
import os
import pwd
import signal
import stat
import sys
from pathlib import Path


def state_directory():
    uid = os.geteuid()
    if uid == 0 or uid != os.getuid():
        raise PermissionError("Run as the APPLaunch user")
    home = Path(pwd.getpwuid(uid).pw_dir)
    directory = home / ".local/share/cardputerfido-store"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise PermissionError("Unsafe application directory")
    return directory


def run():
    os.umask(0o077)
    directory = state_directory()
    lock = os.open(directory / "instance.lock",
                   os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise PermissionError("Unsafe application lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        import vault
        vault.VAULT = directory / "credentials.enc"
        if os.path.lexists(vault.VAULT):
            info = vault.VAULT.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise PermissionError("Unsafe vault path")
        import app
        import usb_manager
        signal.signal(signal.SIGTERM, app.handle_shutdown)
        signal.signal(signal.SIGINT, app.handle_shutdown)
        app.main(usb_preflight=usb_manager.available)
    finally:
        os.close(lock)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        run()
    except Exception as error:
        print("CardputerFIDO stopped:", type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
