from contextlib import contextmanager
import hashlib
#!/usr/bin/env python3

import argparse
import datetime
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from pathlib import Path


VERSION = "1.0-dev"

BASE = Path(__file__).resolve().parent
DEST = Path("/opt/cardputerfido")
VAULT = DEST / "credentials.enc"

BACKUPS = Path("/var/backups/cardputerfido")

SERVICE = Path(
    "/etc/systemd/system/cardputerfido.service"
)

LAUNCHER = Path("/usr/local/bin/cardputerfido")
SUDOERS = Path("/etc/sudoers.d/cardputerfido")

DESKTOP = Path(
    "/usr/share/APPLaunch/applications/"
    "cardputerfido.desktop"
)

ICON = Path(
    "/usr/share/APPLaunch/share/images/"
    "cardputerfido.png"
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, **kwargs
    )


def trusted_path(path):
    path = Path(path).absolute()

    for item in (path, *path.parents):
        info = item.lstat()

        require(
            not stat.S_ISLNK(info.st_mode),
            f"Symbolic link not allowed: {item}"
        )

        require(
            info.st_uid == 0,
            f"Path not owned by root: {item}"
        )

        require(
            not info.st_mode & 0o022,
            f"Unsafe permissions: {item}"
        )


def verify_package():
    trusted_path(BASE)

    manifest = BASE / "SHA256SUMS"

    require(
        manifest.is_file(),
        "Package manifest missing"
    )

    trusted_path(manifest)

    expected = package_files()

    listed = set()

    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)

        require(
            len(digest) == 64
            and all(c in "0123456789abcdef"
                    for c in digest),
            "Invalid package hash"
        )

        require(
            name in expected and name not in listed,
            f"Unexpected manifest entry: {name}"
        )

        listed.add(name)

    require(
        listed == expected,
        "Incomplete package manifest"
    )

    for name in sorted(expected):
        path = BASE / name

        trusted_path(path)

        require(
            path.is_file(),
            f"Invalid package file: {name}"
        )

    run(
        "/usr/bin/sha256sum",
        "--check",
        "--strict",
        "SHA256SUMS",
        cwd=BASE
    )

    print("PACKAGE INTEGRITY OK")


APP_FILES = (
    "app.py",
    "app_events.py",
    "cardputerfido.py",
    "client_pin.py",
    "client_pin_handler.py",
    "credential_manager.py",
    "credentials.py",
    "ctap_validation.py",
    "display.py",
    "menu.py",
    "navigation.py",
    "password_ui.py",
    "pin_state.py",
    "power.py",
    "presence.py",
    "recover-usb.py",
    "safe_cbor.py",
    "setup-usb.sh",
    "stop-usb.sh",
    "u2f.py",
    "usb_manager.py",
    "user_verification.py",
    "vault.py",
    "vault_format.py",
    "version.py",
)


def package_files():
    names = {
        "install.sh",
        "installer.py",
        "detect-system.py",
        "dependencies.sh",
        "diagnostics.sh",
        "README.md",
        "CHANGELOG.md",
        "LICENSE",
        "app-builder.json",
        "screenshots/menu.png",
        "screenshots/confirmation.png",
        "store/README.md",
        "store/build.py",
        "store/cardputerfido-store.desktop",
        "store/entry.py",
        "store/screens.py",
        "store/test_store.py",
        "store/usb_manager.py",
        "tests/test_installation.py",
        "tests/test_upgrade.py",
        "tests/test_maintenance.py",
        "tests/test_transaction.py",
        "tests/test_startup_guard.py",
        "tests/test_protocol_regression.py",
        "maintenance.py",
        "update.sh",
        "uninstall.sh",
        "rollback.sh",
    }

    actual = {
        p.name
        for pattern in ("*.py", "*.sh")
        for p in (BASE / "app").glob(pattern)
    }

    require(
        actual == set(APP_FILES),
        "Unexpected or missing application modules"
    )

    names.update(
        "app/" + name for name in APP_FILES
    )

    names.update(
        "integration/" + name
        for name in (
            "cardputerfido.service",
            "launcher",
            "sudoers",
            "cardputerfido.desktop",
            "cardputerfido.png"
        )
    )

    return names


def detect_system(username):
    args = [
        "/usr/bin/python3",
        "-I", "-B",
        str(BASE / "detect-system.py"),
        "--json"
    ]

    if username:
        args.extend(["--user", username])

    result = run(
        *args,
        capture_output=True,
        text=True
    )

    return json.loads(result.stdout)


def check_services():
    for name in (
        "cardputerfido.service",
        "cardputerfido-dev.service"
    ):
        result = subprocess.run(
            [
                "/usr/bin/systemctl",
                "show", name,
                "--property=ActiveState",
                "--value"
            ],
            capture_output=True,
            text=True
        )

        state = result.stdout.strip()

        require(
            state in ("inactive", "failed"),
            f"Stop {name} before installing"
        )


def usb_id(value):
    if not re.fullmatch(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{4}", value) or value[:4].lower() in ("0000", "ffff"):
        raise argparse.ArgumentTypeError("Expected an authorized USB VID:PID (four hex digits each)")
    return value.lower()


def build_files(info, usb_identity):
    usb_identity = usb_id(usb_identity)
    files = {}

    username = info["user"]["username"]
    uid = info["user"]["uid"]
    udc = info["usb"]["udc"]

    for name in APP_FILES:
        path = BASE / "app" / name
        data = path.read_bytes()

        if path.name in (
            "usb_manager.py",
            "recover-usb.py",
            "setup-usb.sh"
        ):
            data = data.replace(
                b"3f980000.usb",
                udc.encode()
            )

        if path.name == "usb_manager.py":
            marker = b'USB_ID = ""'
            require(data.count(marker) == 1, "Missing or ambiguous USB ID placeholder")
            data = data.replace(marker, f'USB_ID = "{usb_identity}"'.encode("ascii"))

        if path.name == "version.py":
            data = (
                f'VERSION = "{VERSION}"\n'
            ).encode()

        mode = (
            0o755 if path.suffix == ".sh"
            else 0o644
        )

        files[DEST / path.name] = (data, mode)

    integration = BASE / "integration"

    service = (
        integration / "cardputerfido.service"
    ).read_text()

    service = service.replace(
        "user@1000.service",
        f"user@{uid}.service"
    )

    service = service.replace(
        "v0.9.4",
        f"v{VERSION}"
    )

    files[SERVICE] = (service.encode(), 0o644)

    files[LAUNCHER] = (
        (integration / "launcher").read_bytes(),
        0o755
    )

    sudoers = (
        f'{username} ALL=(root) NOPASSWD: '
        '/usr/local/bin/cardputerfido ""\n'
    )

    files[SUDOERS] = (sudoers.encode(), 0o440)

    files[DESKTOP] = (
        (
            integration / "cardputerfido.desktop"
        ).read_bytes(),
        0o644
    )

    files[ICON] = (
        (
            integration / "cardputerfido.png"
        ).read_bytes(),
        0o644
    )

    validate_native_override()
    files[native_override_path()] = (None, None)

    require(
        VAULT not in files,
        "Vault must never be replaced"
    )

    return files


def validate_files(files):
    for path, (data, mode) in files.items():
        if data is None:
            continue
        if path.suffix == ".py":
            compile(data, str(path), "exec")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)

        for path, (data, mode) in files.items():
            if data is None:
                continue
            if path.suffix == ".sh" or path == LAUNCHER:
                script = root / path.name
                script.write_bytes(data)

                run("/usr/bin/bash", "-n", str(script))

        sudoers = root / "sudoers"
        sudoers.write_bytes(files[SUDOERS][0])
        sudoers.chmod(0o440)

        run(
            "/usr/sbin/visudo",
            "-cf",
            str(sudoers)
        )

    print("INSTALLATION FILES VALIDATED")


def atomic_write(path, data, mode):
    trusted_path(path.parent)

    if path.exists() or path.is_symlink():
        trusted_path(path)

        require(
            path.is_file(),
            f"Invalid destination: {path}"
        )

    fd, temporary = tempfile.mkstemp(
        prefix=".cpfido-",
        dir=path.parent
    )

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())

        os.replace(temporary, path)
        sync_directory(path.parent)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def create_backup(files):
    require(VAULT not in files, "Vault backup is forbidden")
    BACKUPS.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700
    )

    trusted_path(BACKUPS)

    stamp = datetime.datetime.now().strftime(
        "%Y%m%d-%H%M%S-%f"
    )

    backup = BACKUPS / f"installer-{stamp}"
    backup.mkdir(mode=0o700)

    entries = []

    for index, path in enumerate(files):
        entry = {
            "path": str(path),
            "exists": path.exists(),
            "backup_file": str(index)
        }

        if path.exists():
            trusted_path(path)

            require(
                path.is_file(),
                f"Invalid existing file: {path}"
            )

            shutil.copy2(path, backup / str(index))

            entry["sha256"] = hashlib.sha256(
                (backup / str(index)).read_bytes()
            ).hexdigest()

            entry["mode"] = stat.S_IMODE(
                path.stat().st_mode
            )

        entries.append(entry)

    (backup / "manifest.json").write_text(
        json.dumps(entries, indent=2)
    )

    print(f"BACKUP CREATED: {backup}")

    return backup, entries


def verify_backup_contents(backup, entries):
    for entry in entries:
        if not entry["exists"]:
            continue

        source = backup / entry["backup_file"]

        trusted_path(source)

        require(
            source.is_file(),
            "Backup file missing"
        )

        digest = hashlib.sha256(
            source.read_bytes()
        ).hexdigest()

        require(
            digest == entry.get("sha256"),
            f"Backup integrity failure: {source}"
        )


def restore_files(backup, entries):
    verify_backup_contents(backup, entries)

    for entry in reversed(entries):
        path = Path(entry["path"])

        if entry["exists"]:
            data = (
                backup / entry["backup_file"]
            ).read_bytes()

            atomic_write(
                path,
                data,
                entry["mode"]
            )

        elif path.exists():
            path.unlink()
            sync_directory(path.parent)

    run(
        "/usr/bin/systemctl",
        "daemon-reload"
    )

    print("PREVIOUS APPLICATION FILES RESTORED")



TRANSACTION_DIR = Path(
    "/var/lib/cardputerfido-maintenance"
)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)

    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending_transaction():
    return TRANSACTION_DIR / "pending.json"


def require_clean_transaction():
    require(
        not os.path.lexists(pending_transaction()),
        "Interrupted maintenance detected. Recovery required."
    )


def begin_transaction(backup, operation):
    require_clean_transaction()

    TRANSACTION_DIR.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True
    )

    trusted_path(TRANSACTION_DIR)

    # Flush backup contents before modifying installed files.
    for path in backup.iterdir():
        if path.is_file():
            with path.open("rb") as file:
                os.fsync(file.fileno())

    sync_directory(backup)
    sync_directory(backup.parent)
    sync_directory(TRANSACTION_DIR.parent)

    data = json.dumps({
        "backup": str(backup),
        "operation": operation
    }).encode()

    atomic_write(
        pending_transaction(),
        data,
        0o600
    )

    sync_directory(TRANSACTION_DIR)

    print("MAINTENANCE TRANSACTION STARTED")


def finish_transaction():
    pending_transaction().unlink()
    sync_directory(TRANSACTION_DIR)

    print("MAINTENANCE TRANSACTION COMPLETE")


def install(files, upgrade):
    created_directory = not DEST.exists()

    if not created_directory:
        trusted_path(DEST)

    require_clean_transaction()

    backup, entries = create_backup(files)

    begin_transaction(
        backup,
        "upgrade" if upgrade else "install"
    )

    try:
        DEST.mkdir(mode=0o755, exist_ok=True)

        if created_directory:
            DEST.chmod(0o755)
            sync_directory(DEST.parent)

        for path, (data, mode) in files.items():
            if data is None:
                require(path == native_override_path(), "Invalid removal target")
                validate_native_override()
                if os.path.lexists(path):
                    path.unlink()
                    sync_directory(path.parent)
                    print(f"Removed migrated override: {path}")
            else:
                atomic_write(path, data, mode)
                print(f"Installed: {path}")

        run(
            "/usr/bin/python3",
            "-m", "py_compile",
            *[
                str(path)
                for path in files
                if path.suffix == ".py"
            ]
        )

        run(
            "/usr/sbin/visudo",
            "-cf",
            str(SUDOERS)
        )

        run(
            "/usr/bin/systemd-analyze",
            "verify",
            str(SERVICE)
        )

        run(
            "/usr/bin/systemctl",
            "daemon-reload"
        )

    except BaseException:
        print(
            "INSTALLATION FAILED - RESTORING FILES",
            file=sys.stderr
        )

        restore_files(backup, entries)
        finish_transaction()

        if created_directory:
            cache = DEST / "__pycache__"

            if cache.is_dir():
                shutil.rmtree(cache)

            if DEST.exists() and not any(DEST.iterdir()):
                DEST.rmdir()

        raise

    finish_transaction()

    print()
    print("INSTALLATION COMPLETE")
    print(f"CardputerFIDO {VERSION}")

    if upgrade:
        print("Existing vault preserved")

    print("Launch CardputerFIDO from APPLaunch")




SYSTEMD_DIR = Path("/etc/systemd/system")


def native_override_path():
    return SYSTEMD_DIR / "cardputerfido.service.d" / "native-launcher.conf"


def validate_native_override():
    override = native_override_path()
    if not os.path.lexists(override):
        return
    trusted_path(override)
    require(override.is_file(), "Invalid native launcher override")
    require(
        hashlib.sha256(override.read_bytes()).hexdigest()
        == "ed77cbf26a101e5e55d4f74485cff546b92f0ce5021a608c7300542e1f1aa733",
        "Unrecognized native launcher override; manual review required"
    )


@contextmanager
def startup_guard(recover=False):
    state = TRANSACTION_DIR
    blocked = state / "blocked"

    if recover:
        require(
            pending_transaction().is_file() or blocked.is_file(),
            "No interrupted maintenance found"
        )
        if os.path.lexists(blocked):
            trusted_path(blocked)
            require(blocked.is_file(), "Invalid startup guard")
    else:
        require_clean_transaction()

        require(
            not os.path.lexists(blocked),
            "Maintenance startup guard already active"
        )

    state.mkdir(
        mode=0o700,
        parents=True,
        exist_ok=True
    )

    trusted_path(state)

    data = (
        "[Unit]\n"
        f"ConditionPathExists=!{blocked}\n"
        f"ConditionPathExists=!{pending_transaction()}\n"
    ).encode()

    for service in (
        "cardputerfido",
        "cardputerfido-dev"
    ):
        directory = (
            SYSTEMD_DIR / f"{service}.service.d"
        )

        directory.mkdir(mode=0o755, exist_ok=True)

        trusted_path(directory)

        config = directory / "maintenance-guard.conf"

        if config.exists() or config.is_symlink():
            trusted_path(config)

            require(
                config.read_bytes() == data,
                f"Unexpected startup guard: {config}"
            )
        else:
            atomic_write(config, data, 0o644)

        sync_directory(directory)
        sync_directory(directory.parent)

    atomic_write(blocked, b"maintenance\n", 0o600)

    try:
        run("/usr/bin/systemctl", "daemon-reload")
        check_services()
    except BaseException:
        # No maintenance operation has run yet. Preserve any pre-existing
        # recovery state and only release the marker created by this attempt.
        if not recover and not os.path.lexists(pending_transaction()):
            blocked.unlink()
            sync_directory(state)
        raise

    print("AUTOMATIC STARTUP GUARD ACTIVE")

    try:
        yield

        require_clean_transaction()

    except BaseException:
        print(
            "Startup guard retained for recovery",
            file=sys.stderr
        )
        raise

    else:
        blocked.unlink()
        sync_directory(state)

        print("AUTOMATIC STARTUP GUARD RELEASED")


@contextmanager
def maintenance_lock(recover=False):
    descriptors = []

    try:
        for name in (
            "/run/cardputerfido.lock",
            "/run/cardputerfido-instance.lock"
        ):
            fd = os.open(
                name,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                0o600
            )

            descriptors.append(fd)

            info = os.fstat(fd)

            require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == 0
                and not info.st_mode & 0o022,
                "Unsafe application lock"
            )

            try:
                fcntl.flock(
                    fd,
                    fcntl.LOCK_EX | fcntl.LOCK_NB
                )
            except BlockingIOError:
                raise RuntimeError(
                    "CardputerFIDO is running or busy"
                )

        check_services()

        with startup_guard(recover=recover):
            yield

    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def main():
    parser = argparse.ArgumentParser(
        description="CardputerFIDO automated installer"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true"
    )

    parser.add_argument(
        "--upgrade",
        action="store_true"
    )

    parser.add_argument("--user")
    parser.add_argument(
        "--usb-id", type=usb_id, required=True, metavar="VID:PID",
        help="Authorized USB vendor and product IDs (four hex digits each)"
    )

    parser.add_argument(
        "--reinstall",
        action="store_true"
    )

    args = parser.parse_args()

    require(
        os.geteuid() == 0,
        "Root privileges required"
    )

    os.umask(0o077)

    verify_package()
    check_services()

    require(
        not (args.reinstall and args.upgrade),
        "Choose upgrade or reinstall"
    )

    installed = (DEST / "app.py").exists()

    if not args.dry_run:
        if args.upgrade:
            require(
                installed,
                "No existing installation found"
            )
        elif args.reinstall:
            require(
                not installed and VAULT.is_file(),
                "No preserved vault available for reinstall"
            )
        else:
            require(
                not installed and not VAULT.exists(),
                "Use --upgrade or --reinstall"
            )

    if DEST.exists():
        trusted_path(DEST)

    if VAULT.exists():
        trusted_path(VAULT)

    info = detect_system(args.user)

    print(json.dumps(info, indent=2))

    files = build_files(info, args.usb_id)
    validate_files(files)

    print()
    print("INSTALLATION PLAN")
    print(f"Version: {VERSION}")
    print(f"USB VID:PID: {args.usb_id}")
    print(
        "Mode:",
        "Upgrade" if installed else "Fresh installation"
    )
    print(f"Files to install: {len(files)}")
    print(f"Target: {DEST}")
    print(
        "Existing vault:",
        "Preserve" if VAULT.exists() else "None"
    )
    print(
        "Missing dependencies:",
        info["missing_packages"]
    )

    if args.dry_run:
        for path, (data, _) in files.items():
            action = "remove" if data is None else "install"
            print(f"Would {action}: {path}")

        print()
        print("DRY RUN COMPLETE")
        print("No persistent system changes made")
        return 0

    run(
        "/usr/bin/bash",
        str(BASE / "dependencies.sh"),
        "--install"
    )

    with maintenance_lock():
        detect_system(args.user)
        install(files, args.upgrade)

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())

    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
