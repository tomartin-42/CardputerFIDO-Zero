#!/usr/bin/env python3

import argparse
import fcntl
import hashlib
import json
import os
import stat
import sys
import types

from pathlib import Path

def load_trusted_installer():
    source = Path(os.path.abspath(__file__)).parent / "installer.py"
    for path in (source, *source.parents):
        info = path.lstat()
        if (stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            raise RuntimeError(f"Untrusted installer path: {path}")
    if not source.is_file():
        raise RuntimeError("Invalid installer source")
    module = types.ModuleType("installer")
    module.__file__ = str(source)
    exec(compile(source.read_bytes(), str(source), "exec"), module.__dict__)
    return module


if __name__ == "__main__":
    i = load_trusted_installer()
else:
    import installer as i


def managed_paths():
    paths = set()

    for name in i.APP_FILES:
        paths.add(i.DEST / name)

    paths.update({
        i.SERVICE,
        i.LAUNCHER,
        i.SUDOERS,
        i.DESKTOP,
        i.ICON,
        i.native_override_path()
    })

    return paths


def validate_backup(backup):
    backup = Path(backup).absolute()

    i.require(
        backup.parent == i.BACKUPS,
        "Backup outside backup directory"
    )

    i.require(
        backup.name.startswith("installer-"),
        "Unsupported backup type"
    )

    i.trusted_path(backup)

    manifest = backup / "manifest.json"

    i.trusted_path(manifest)

    entries = json.loads(manifest.read_text())

    i.require(
        isinstance(entries, list) and entries,
        "Invalid backup manifest"
    )

    allowed = managed_paths()
    seen = set()

    for entry in entries:
        path = Path(entry["path"])

        i.require(
            path in allowed and path not in seen,
            f"Invalid backup destination: {path}"
        )

        seen.add(path)

        i.require(
            path != i.VAULT,
            "Vault restoration is forbidden"
        )

        i.require(
            type(entry["exists"]) is bool,
            "Invalid backup entry"
        )

        name = entry["backup_file"]

        i.require(
            isinstance(name, str) and name.isdecimal(),
            "Invalid backup filename"
        )

        if entry["exists"]:
            source = backup / name

            i.trusted_path(source)

            i.require(
                source.is_file(),
                "Backup file missing"
            )

            i.require(
                entry["mode"] in (
                    0o440, 0o600, 0o644, 0o700, 0o755
                ),
                "Invalid backup permissions"
            )

    i.verify_backup_contents(backup, entries)

    return entries


def uninstall(dry_run):
    files = {}
    i.validate_native_override()

    for path in sorted(managed_paths()):
        if path.exists() or path.is_symlink():
            i.trusted_path(path)

            i.require(
                path.is_file(),
                f"Invalid managed file: {path}"
            )

            files[path] = (
                path.read_bytes(),
                path.stat().st_mode & 0o777
            )

    print("UNINSTALLATION PLAN")

    for path in files:
        print(f"Would remove: {path}")

    print(f"Preserve: {i.VAULT}")

    if dry_run:
        print("UNINSTALL DRY RUN COMPLETE")
        return

    i.require(files, "No installation found")

    i.require_clean_transaction()

    backup, entries = i.create_backup(files)

    i.begin_transaction(backup, "uninstall")

    try:
        for path in files:
            path.unlink()
            i.sync_directory(path.parent)

        i.run(
            "/usr/bin/systemctl",
            "daemon-reload"
        )

    except BaseException:
        i.restore_files(backup, entries)
        i.finish_transaction()
        raise

    i.finish_transaction()

    print("UNINSTALL COMPLETE")
    print("Existing vault preserved")
    print(f"Recovery backup: {backup}")


def rollback(backup, dry_run):
    backup = Path(backup).absolute()
    entries = validate_backup(backup)
    restored_paths = {Path(entry["path"]) for entry in entries}
    i.require(
        i.SERVICE not in restored_paths or i.native_override_path() in restored_paths,
        "Legacy backup lacks native launcher override state; manual review required"
    )

    print("ROLLBACK PLAN")

    for entry in entries:
        action = (
            "Restore"
            if entry["exists"]
            else "Remove"
        )

        print(f"{action}: {entry['path']}")

    print(f"Preserve: {i.VAULT}")

    if dry_run:
        print("ROLLBACK DRY RUN COMPLETE")
        return

    current = {
        Path(entry["path"]): (b"", 0o644)
        for entry in entries
    }

    i.require_clean_transaction()

    recovery, previous = i.create_backup(current)

    i.begin_transaction(recovery, "rollback")

    try:
        i.DEST.mkdir(mode=0o755, exist_ok=True)

        i.restore_files(backup, entries)

        if i.SUDOERS.exists():
            i.run(
                "/usr/sbin/visudo",
                "-cf",
                str(i.SUDOERS)
            )

        if i.SERVICE.exists():
            i.run(
                "/usr/bin/systemd-analyze",
                "verify",
                str(i.SERVICE)
            )

    except BaseException:
        i.restore_files(recovery, previous)
        i.finish_transaction()
        raise

    i.finish_transaction()

    print("ROLLBACK COMPLETE")
    print("Current vault preserved")


def list_backups():
    if not i.BACKUPS.exists():
        print("No backups available")
        return

    i.trusted_path(i.BACKUPS)

    for path in sorted(
        i.BACKUPS.glob("installer-*"),
        reverse=True
    ):
        try:
            entries = validate_backup(path)

            print(f"{path} ({len(entries)} files)")

        except Exception as error:
            print(f"Invalid backup: {path}: {error}")



def recover_interrupted():
    marker = i.pending_transaction()

    i.require(
        marker.is_file(),
        "No interrupted maintenance found"
    )

    i.trusted_path(marker)

    state = json.loads(marker.read_text())

    backup = Path(state["backup"])

    entries = validate_backup(backup)

    i.DEST.mkdir(mode=0o755, exist_ok=True)

    i.restore_files(backup, entries)

    if i.SUDOERS.exists():
        i.run(
            "/usr/sbin/visudo",
            "-cf",
            str(i.SUDOERS)
        )

    if i.SERVICE.exists():
        i.run(
            "/usr/bin/systemd-analyze",
            "verify",
            str(i.SERVICE)
        )

    i.finish_transaction()

    print("INTERRUPTED MAINTENANCE RECOVERED")
    print("Current vault preserved")


def verify_installed_snapshot(backup):
    entries = validate_backup(backup)
    i.require(
        {Path(entry["path"]) for entry in entries} == managed_paths(),
        "Backup does not cover all managed files"
    )

    for entry in entries:
        path = Path(entry["path"])
        present = os.path.lexists(path)
        i.require(present == entry["exists"], f"Installed state differs: {path}")
        if present:
            i.trusted_path(path)
            i.require(path.is_file(), f"Invalid installed file: {path}")
            i.require(path.stat().st_mode & 0o7777 == entry["mode"],
                      f"Installed permissions differ: {path}")
            i.require(hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"],
                      f"Installed content differs: {path}")

    if i.SUDOERS.exists():
        i.run("/usr/sbin/visudo", "-cf", str(i.SUDOERS))
    if i.SERVICE.exists():
        i.run("/usr/bin/systemd-analyze", "verify", str(i.SERVICE))
    print("INSTALLED STATE MATCHES BACKUP")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "operation",
        choices=("uninstall", "rollback", "list", "recover")
    )

    parser.add_argument("--backup")
    parser.add_argument("--dry-run", action="store_true")

    args = parser.parse_args()

    i.require(
        os.geteuid() == 0,
        "Root privileges required"
    )

    os.umask(0o077)

    i.verify_package()

    if args.operation == "list":
        list_backups()
        return 0

    i.check_services()

    if args.operation == "rollback":
        i.require(
            args.backup,
            "Specify a backup with --backup"
        )

    if args.operation == "recover":
        i.require(
            not args.dry_run,
            "Recovery does not support dry run"
        )

        with i.maintenance_lock(recover=True):

            i.require(
                not Path(
                    "/sys/kernel/config/usb_gadget/cardputerfido"
                ).exists(),
                "FIDO USB gadget still exists"
            )

            if os.path.lexists(i.pending_transaction()):
                i.require(not args.backup, "Do not specify a backup for a pending transaction")
                recover_interrupted()
            else:
                i.require(args.backup, "Specify a complete matching backup with --backup")
                verify_installed_snapshot(args.backup)

        return 0

    if args.dry_run:
        if args.operation == "uninstall":
            uninstall(True)
        else:
            rollback(args.backup, True)

        return 0

    with i.maintenance_lock():

        i.require(
            not Path(
                "/sys/kernel/config/usb_gadget/cardputerfido"
            ).exists(),
            "FIDO USB gadget still exists"
        )

        if args.operation == "uninstall":
            uninstall(False)
        else:
            rollback(args.backup, False)

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())

    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
