import sys
import tempfile

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

import installer as i
import maintenance as m


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)

    dest = root / "application"
    dest.mkdir(mode=0o755)

    backups = root / "backups"
    backups.mkdir(mode=0o700)

    vault = dest / "credentials.enc"
    vault.write_bytes(b"TEST VAULT ORIGINAL")
    vault.chmod(0o600)

    application = dest / "app.py"
    application.write_text("VERSION = 'test'\n")
    application.chmod(0o644)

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
    ), patch.object(
        i, "trusted_path"
    ):

        m.uninstall(True)

        assert application.exists()
        assert vault.read_bytes() == b"TEST VAULT ORIGINAL"

        print("OK 1: Dry run preserves application")
        print("OK 2: Dry run preserves vault")

        m.uninstall(False)

        assert not application.exists()

        print("OK 3: Application removed")

        assert vault.read_bytes() == b"TEST VAULT ORIGINAL"

        print("OK 4: Vault preserved after uninstall")

        backup = next(backups.glob("installer-*"))

        entries = m.validate_backup(backup)

        assert entries

        print("OK 5: Recovery backup validated")

        m.rollback(backup, True)

        assert not application.exists()

        print("OK 6: Rollback dry run changes nothing")

        # Simulate credentials updated after backup.
        vault.write_bytes(b"TEST VAULT NEW STATE")

        m.rollback(backup, False)

        assert application.read_text() == "VERSION = 'test'\n"

        print("OK 7: Application restored")

        assert vault.read_bytes() == b"TEST VAULT NEW STATE"

        print("OK 8: Current vault preserved during rollback")

        import json

        manifest = backup / "manifest.json"

        entries[0]["path"] = str(vault)
        manifest.write_text(json.dumps(entries))

        try:
            m.validate_backup(backup)

        except RuntimeError:
            print("OK 9: Vault restoration rejected")

        else:
            raise AssertionError(
                "Unsafe vault restoration allowed"
            )

        entries[0]["path"] = str(root / "unexpected-file")
        manifest.write_text(json.dumps(entries))

        try:
            m.validate_backup(backup)

        except RuntimeError:
            print("OK 10: Unexpected destination rejected")

        else:
            raise AssertionError(
                "Unexpected destination allowed"
            )

print()
print("MAINTENANCE ISOLATED TESTS: 10/10 OK")
