import os
import sys
import tempfile
import subprocess
import base64

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

import installer as i
import maintenance as m

os.umask(0o077)

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    systemd = root / "systemd"
    override_dir = systemd / "cardputerfido.service.d"
    override_dir.mkdir(parents=True)
    override = override_dir / "native-launcher.conf"
    original = base64.b64decode(
        "W1NlcnZpY2VdCgpFeGVjU3RhcnRQcmU9CkV4ZWNTdGFydFByZT0vdXNyL2Jpbi9weXRob24zIC1FIC1zIC9vcHQvY2FyZHB1dGVyZmlkby9yZWNvdmVyLXVzYi5weSBwcmVwYXJlCgpFeGVjU3RvcFBvc3Q9CkV4ZWNTdG9wUG9zdD0tL3Vzci9iaW4vcHl0aG9uMyAtRSAtcyAvb3B0L2NhcmRwdXRlcmZpZG8vcmVjb3Zlci11c2IucHkgcmVjb3Zlcgo="
    )
    override.write_bytes(original)
    dest = root / "app"
    dest.mkdir()
    service = root / "service"
    service.write_bytes(b"old service")
    application = dest / "app.py"
    application.write_bytes(b"old app")
    with patch.multiple(i, SYSTEMD_DIR=systemd, DEST=dest, VAULT=dest / "vault",
                        BACKUPS=root / "backups", TRANSACTION_DIR=root / "transactions",
                        SERVICE=service, LAUNCHER=root / "launcher", SUDOERS=root / "sudoers",
                        DESKTOP=root / "desktop", ICON=root / "icon"), \
         patch.object(i, "trusted_path"), patch.object(i, "run") as run:
        files = {application: (b"new app", 0o644), service: (b"new service", 0o644),
                 override: (None, None)}
        i.install(files, True)
        assert not override.exists()
        backup = next(i.BACKUPS.glob("installer-*"))
        m.rollback(backup, False)
        assert override.read_bytes() == original
        assert service.read_bytes() == b"old service"
        interrupted, _ = i.create_backup(files)
        i.begin_transaction(interrupted, "upgrade")
        service.write_bytes(b"partially installed")
        override.unlink()
        m.recover_interrupted()
        assert override.read_bytes() == original
        assert service.read_bytes() == b"old service"
        legacy, _ = i.create_backup({service: (b"", 0o644)})
        try:
            m.rollback(legacy, True)
        except RuntimeError:
            pass
        else:
            raise AssertionError("Legacy unit backup without override state accepted")
        assert override.read_bytes() == original
        def fail_compile(*args, **kwargs):
            if "py_compile" in args:
                raise subprocess.CalledProcessError(1, args)
        run.side_effect = fail_compile
        try:
            i.install(files, True)
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("Migration failure ignored")
        assert override.read_bytes() == original
        assert service.read_bytes() == b"old service"
        override.write_bytes(b"unknown override")
        try:
            i.validate_native_override()
        except RuntimeError:
            pass
        else:
            raise AssertionError("Unknown override accepted")

with tempfile.TemporaryDirectory() as directory:
    package = Path(directory)
    (package / "app").mkdir()
    (package / "integration").mkdir()
    (package / "app" / "app.py").write_text("VERSION = 1\n")
    (package / "app" / "unexpected.py").write_text("unexpected\n")
    for name in ("cardputerfido.service", "launcher", "cardputerfido.desktop", "cardputerfido.png"):
        (package / "integration" / name).write_bytes(b"fixture")
    info = {"user": {"username": "test", "uid": 1000}, "usb": {"udc": "test"}}
    with patch.multiple(i, BASE=package, SYSTEMD_DIR=package, APP_FILES=("app.py",)):
        plan = i.build_files(info, "abcd:0123")
    assert i.DEST / "app.py" in plan
    assert i.DEST / "unexpected.py" not in plan

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)

    dest = root / "application"
    backups = root / "backups"
    vault = dest / "credentials.enc"
    application = dest / "app.py"
    version = dest / "version.py"

    with patch.multiple(
        i,
        SYSTEMD_DIR=root / "systemd",
        DEST=dest,
        VAULT=vault,
        BACKUPS=backups,
        TRANSACTION_DIR=root / "transactions",
        SERVICE=root / "service",
        LAUNCHER=root / "launcher",
        SUDOERS=root / "sudoers",
        DESKTOP=root / "desktop",
        ICON=root / "icon"
    ), patch.object(
        i, "run"
    ) as mocked_run, patch.object(
        i, "trusted_path"
    ):

        files_v1 = {
            application: (b"print('Version 1')\n", 0o644),
            version: (b'VERSION = "1"\n', 0o644)
        }

        # Fresh installation

        i.install(files_v1, False)

        assert application.exists()
        assert version.read_bytes() == b'VERSION = "1"\n'

        print("OK 1: Fresh installation")

        assert not vault.exists()

        print("OK 2: No unintended vault creation")

        assert dest.stat().st_mode & 0o777 == 0o755

        print("OK 3: Application directory permissions")

        vault.write_bytes(b"TEST VAULT STATE 1")
        vault.chmod(0o600)

        # Upgrade

        files_v2 = {
            application: (b"print('Version 2')\n", 0o644),
            version: (b'VERSION = "2"\n', 0o644)
        }

        with patch.object(i.shutil, "copy2", wraps=i.shutil.copy2) as copy_file:
            i.install(files_v2, True)
        assert all(call.args[0] != vault for call in copy_file.call_args_list)
        try:
            i.create_backup({vault: (b"", 0o600)})
        except RuntimeError:
            pass
        else:
            raise AssertionError("Vault included in backup")

        assert version.read_bytes() == b'VERSION = "2"\n'

        print("OK 4: Application upgraded")

        assert vault.read_bytes() == b"TEST VAULT STATE 1"

        print("OK 5: Vault preserved during upgrade")

        upgrade_backup = sorted(
            backups.glob("installer-*")
        )[-1]

        assert not (upgrade_backup / "credentials.enc.emergency").exists()

        entries = m.validate_backup(upgrade_backup)

        assert all(
            "sha256" in entry
            for entry in entries
            if entry["exists"]
        )

        print("OK 6: Backup hashes validated")

        # Rollback with newer vault state

        vault.write_bytes(b"TEST VAULT STATE 2")

        m.rollback(upgrade_backup, False)

        assert version.read_bytes() == b'VERSION = "1"\n'

        print("OK 7: Previous application restored")

        assert vault.read_bytes() == b"TEST VAULT STATE 2"

        print("OK 8: Current vault preserved on rollback")

        # Damaged backup rejection

        entry = next(
            e for e in entries if e["exists"]
        )

        damaged = upgrade_backup / entry["backup_file"]
        original = damaged.read_bytes()

        damaged.write_bytes(b"CORRUPTED BACKUP")

        try:
            m.validate_backup(upgrade_backup)

        except RuntimeError:
            print("OK 9: Corrupted backup rejected")

        else:
            raise AssertionError("Corruption accepted")

        damaged.write_bytes(original)

        # Uninstallation

        m.uninstall(False)

        assert not application.exists()
        assert not version.exists()

        print("OK 10: Application uninstalled")

        assert vault.read_bytes() == b"TEST VAULT STATE 2"

        print("OK 11: Vault preserved on uninstall")

        # Reinstallation

        i.install(files_v2, False)

        assert application.exists()
        assert version.read_bytes() == b'VERSION = "2"\n'

        print("OK 12: Application reinstalled")

        assert vault.read_bytes() == b"TEST VAULT STATE 2"

        print("OK 13: Reinstallation preserves vault")

        # Simulate validation failure after writing files.

        def simulated_command(*args, **kwargs):
            if "-m" in args and "py_compile" in args:
                raise subprocess.CalledProcessError(
                    1, args
                )

        mocked_run.side_effect = simulated_command

        try:
            i.install(files_v1, True)

        except subprocess.CalledProcessError:
            print("OK 14: Installation failure detected")

        else:
            raise AssertionError("Failure not detected")

        assert version.read_bytes() == b'VERSION = "2"\n'
        assert application.read_bytes() == b"print('Version 2')\n"

        print("OK 15: Failed upgrade rolled back")

        assert vault.read_bytes() == b"TEST VAULT STATE 2"

        print("OK 16: Failed upgrade preserves vault")

        assert vault.stat().st_mode & 0o777 == 0o600

        print("OK 17: Vault permissions preserved")

print()
print("INSTALLATION LIFECYCLE TESTS: 17/17 OK")
