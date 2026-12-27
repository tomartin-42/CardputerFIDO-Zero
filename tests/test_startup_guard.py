import os
import sys
import tempfile

from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1])
)

import installer as i

os.umask(0o077)

with tempfile.TemporaryDirectory(
    prefix="cpfido-guard-"
) as directory:

    root = Path(directory)

    systemd = root / "systemd"
    systemd.mkdir()

    with patch.object(i, "SYSTEMD_DIR", systemd):
        i.validate_native_override()
        override_dir = systemd / "cardputerfido.service.d"
        override_dir.mkdir()
        override = override_dir / "native-launcher.conf"
        override.symlink_to(root / "missing")
        try:
            i.validate_native_override()
        except RuntimeError:
            pass
        else:
            raise AssertionError("Native override ignored")
        override.unlink()

    state = root / "maintenance"
    blocked = state / "blocked"

    with patch.multiple(
        i,
        SYSTEMD_DIR=systemd,
        TRANSACTION_DIR=state
    ), patch.object(
        i, "run"
    ), patch.object(
        i, "check_services"
    ), patch.object(
        i, "trusted_path"
    ):

        with i.startup_guard():
            assert blocked.is_file()

            print("OK 1: Startup guard created")

            for service in (
                "cardputerfido",
                "cardputerfido-dev"
            ):
                config = (
                    systemd
                    / f"{service}.service.d"
                    / "maintenance-guard.conf"
                )

                assert config.is_file()

                assert (
                    f"ConditionPathExists=!{blocked}"
                    in config.read_text()
                )

            print("OK 2: Both services protected")

        assert not blocked.exists()

        print("OK 3: Guard released after success")

        try:
            with i.startup_guard():
                raise RuntimeError("Simulated failure")

        except RuntimeError:
            pass

        assert blocked.exists()

        print("OK 4: Guard retained after failure")

        try:
            with i.startup_guard():
                raise AssertionError(
                    "Unexpected maintenance permitted"
                )

        except RuntimeError:
            print("OK 5: New maintenance rejected")

        else:
            raise AssertionError("Guard ignored")

        i.pending_transaction().write_text("{}")

        with i.startup_guard(recover=True):
            assert blocked.exists()
            i.pending_transaction().unlink()

        assert not blocked.exists()

        print("OK 6: Guard released after recovery")

        with patch.object(i, "check_services", side_effect=RuntimeError("failure")):
            try:
                with i.startup_guard():
                    raise AssertionError("Unexpected operation")
            except RuntimeError:
                pass
            else:
                raise AssertionError("Setup failure ignored")
            assert not blocked.exists()

            i.pending_transaction().write_text("{}")
            blocked.write_text("maintenance\n")
            try:
                with i.startup_guard(recover=True):
                    raise AssertionError("Unexpected recovery")
            except RuntimeError:
                pass
            else:
                raise AssertionError("Recovery setup failure ignored")
            assert blocked.exists() and i.pending_transaction().exists()

        blocked.unlink()
        i.pending_transaction().unlink()

        def fail_with_pending():
            i.pending_transaction().write_text("{}")
            raise RuntimeError("failure")

        with patch.object(i, "check_services", side_effect=fail_with_pending):
            try:
                with i.startup_guard():
                    raise AssertionError("Unexpected operation")
            except RuntimeError:
                pass
            else:
                raise AssertionError("Setup failure ignored")
        assert blocked.exists() and i.pending_transaction().exists()
        blocked.unlink()
        i.pending_transaction().unlink()

        for marker in (blocked, i.pending_transaction()):
            marker.symlink_to(root / "missing")
            try:
                with i.startup_guard():
                    raise AssertionError("Unexpected maintenance")
            except RuntimeError:
                pass
            else:
                raise AssertionError("Dangling marker ignored")
            marker.unlink()

        print("OK 7: Setup failures and dangling markers handled safely")

print()
print("AUTOMATIC STARTUP GUARD TESTS: 7/7 OK")
