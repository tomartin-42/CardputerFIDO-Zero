import os
import sys
import tempfile
from types import SimpleNamespace

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

import installer as i
import maintenance as m

os.umask(0o077)

with tempfile.TemporaryDirectory(
    prefix="cpfido-transaction-"
) as directory:

    root = Path(directory)

    # Bootstrap reads trusted source directly instead of importing local bytecode.
    bootstrap = root / "bootstrap"
    bootstrap.mkdir()
    source = bootstrap / "installer.py"
    source.write_text("SENTINEL = 'source'\n")
    with patch.object(m, "__file__", str(bootstrap / "maintenance.py")):
        try:
            m.load_trusted_installer()
        except RuntimeError:
            pass
        else:
            raise AssertionError("Untrusted installer accepted")
        trusted = SimpleNamespace(st_mode=0o100644, st_uid=0)
        with patch.object(Path, "lstat", return_value=trusted):
            assert m.load_trusted_installer().SENTINEL == "source"

    dest = root / "application"
    dest.mkdir(mode=0o755)

    vault = dest / "credentials.enc"
    vault.write_bytes(b"TEST VAULT")

    app = dest / "app.py"
    app.write_bytes(b"print('Original')\n")

    with patch.multiple(
        i,
        SYSTEMD_DIR=root / "systemd",
        DEST=dest,
        VAULT=vault,
        BACKUPS=root / "backups",
        TRANSACTION_DIR=root / "transactions",
        SERVICE=root / "service",
        LAUNCHER=root / "launcher",
        SUDOERS=root / "sudoers",
        DESKTOP=root / "desktop",
        ICON=root / "icon"
    ), patch.object(i, "run"), patch.object(i, "trusted_path"):

        backup, entries = i.create_backup({
            app: (b"print('New')\n", 0o644)
        })

        i.begin_transaction(backup, "upgrade")

        assert i.pending_transaction().exists()

        print("OK 1: Persistent transaction created")

        app.write_bytes(b"PARTIAL INSTALLATION")

        try:
            i.require_clean_transaction()
        except RuntimeError:
            print("OK 2: New maintenance rejected")
        else:
            raise AssertionError("Transaction ignored")

        vault.write_bytes(b"CURRENT VAULT STATE")

        m.recover_interrupted()

        assert app.read_bytes() == b"print('Original')\n"

        print("OK 3: Original application recovered")

        assert vault.read_bytes() == b"CURRENT VAULT STATE"

        print("OK 4: Current vault preserved")

        assert not i.pending_transaction().exists()

        print("OK 5: Transaction cleared after recovery")

        i.require_clean_transaction()

        print("OK 6: New maintenance permitted")

        # Damaged backup must leave recovery pending.

        i.begin_transaction(backup, "upgrade")

        saved = backup / entries[0]["backup_file"]
        original = saved.read_bytes()

        saved.write_bytes(b"CORRUPTED")

        try:
            m.recover_interrupted()
        except RuntimeError:
            print("OK 7: Damaged recovery rejected")
        else:
            raise AssertionError("Corruption accepted")

        assert i.pending_transaction().exists()

        print("OK 8: Failed recovery remains pending")

        saved.write_bytes(original)

        m.recover_interrupted()

        assert not i.pending_transaction().exists()

        print("OK 9: Recovery retry successful")

        # A blocked-only recovery must match a complete trusted snapshot.
        blocked = i.TRANSACTION_DIR / "blocked"
        blocked.write_text("maintenance\n")
        systemd = root / "systemd"
        systemd.mkdir()
        with patch.object(i, "SYSTEMD_DIR", systemd), \
             patch.object(i, "check_services"), \
             patch.object(m, "managed_paths", return_value={app}):
            app.write_bytes(b"DIFFERENT")
            try:
                with i.startup_guard(recover=True):
                    m.verify_installed_snapshot(backup)
            except RuntimeError:
                pass
            else:
                raise AssertionError("Different installed state accepted")
            assert blocked.exists()
            app.write_bytes(b"print('Original')\n")
            with patch.object(m, "managed_paths", return_value={app, root / "missing"}):
                try:
                    with i.startup_guard(recover=True):
                        m.verify_installed_snapshot(backup)
                except RuntimeError:
                    pass
                else:
                    raise AssertionError("Incomplete snapshot accepted")
            assert blocked.exists()
            with i.startup_guard(recover=True):
                m.verify_installed_snapshot(backup)
            assert not blocked.exists()
            assert vault.read_bytes() == b"CURRENT VAULT STATE"
            print("OK 10: Blocked-only recovery requires a complete matching snapshot")

print()
print("TRANSACTION RECOVERY TESTS: 10/10 OK")
