"""Exercise the full installer plan against a synthetic 0.9.5 layout."""

import argparse
import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "app")]

import installer as i
import maintenance as m
import vault
from vault_format import decode_vault, default_pin_state


NATIVE_OVERRIDE = b"""[Service]

ExecStartPre=
ExecStartPre=/usr/bin/python3 -E -s /opt/cardputerfido/recover-usb.py prepare

ExecStopPost=
ExecStopPost=-/usr/bin/python3 -E -s /opt/cardputerfido/recover-usb.py recover
"""


class UpgradeTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        paths = {name: root / getattr(i, name).relative_to("/")
                 for name in ("DEST", "VAULT", "BACKUPS", "TRANSACTION_DIR",
                              "SYSTEMD_DIR", "SERVICE", "LAUNCHER", "SUDOERS", "DESKTOP", "ICON")}
        stack.enter_context(patch.multiple(i, **paths))
        stack.enter_context(patch.object(i, "run"))
        stack.enter_context(patch.object(i, "check_services"))
        stack.enter_context(patch.object(i, "trusted_path"))
        stack.enter_context(patch.object(vault, "VAULT", i.VAULT))
        self.override = i.native_override_path()
        self.blocked = i.TRANSACTION_DIR / "blocked"
        self.guard = self.override.parent / "maintenance-guard.conf"
        self.info = {"user": {"username": "test", "uid": 1000}, "usb": {"udc": "3f980000.usb"}}

        # Distinct placeholders make every incorrect restoration observable.
        for path in m.managed_paths():
            self.assertTrue(path.is_relative_to(root))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"synthetic 0.9.5 " + path.name.encode())
            mode = 0o755 if path.suffix == ".sh" or path == i.LAUNCHER else 0o644
            path.chmod(0o440 if path == i.SUDOERS else mode)
        (i.DEST / "version.py").write_text('VERSION = "0.9.5"\n')
        self.override.write_bytes(NATIVE_OVERRIDE)
        # A previous installation already has a persistent startup guard.
        self.guard_text = (
            f"[Unit]\nConditionPathExists=!{self.blocked}\n"
            f"ConditionPathExists=!{i.pending_transaction()}\n"
        )
        self.guard.write_text(self.guard_text)
        self.guard.chmod(0o644)
        self.guard_stat = self.guard.stat()
        self.old = self.snapshot()
        self.plan = i.build_files(self.info, "ABcd:0123")
        self.assertEqual(set(self.plan), m.managed_paths())
        self.assertNotIn(i.VAULT, self.plan)
        self.assertNotIn(self.guard, self.plan)
        i.validate_files(self.plan)

        self.store = vault.Vault()
        self.store.unlock(self.password)
        key = ec.generate_private_key(ec.SECP256R1())
        self.entry = {
            "rp": "example.test", "user": {"id": b"synthetic"}, "resident": True,
            "protocol": "fido2", "counter": 3,
            "private_key": key.private_bytes(serialization.Encoding.DER,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())
        }
        self.pin = dict(default_pin_state(), pin_hash=os.urandom(16), retries=7)
        self.save_state()

    @staticmethod
    def password(prompt):
        return "temporary synthetic test password"

    def save_state(self):
        self.store.save({"format": 4, "credentials": {b"a" * 32: self.entry}, "pin": self.pin})
        self.ciphertext = i.VAULT.read_bytes()
        self.inode = i.VAULT.stat().st_ino

    @staticmethod
    def snapshot():
        return {p: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode)) if p.exists()
                else (None, None) for p in m.managed_paths()}

    def check_state(self, expected):
        self.assertTrue(self.snapshot() == expected, "Managed bytes or permissions changed")
        self.assertFalse(self.blocked.exists())
        self.assertFalse(i.pending_transaction().exists())
        self.assertEqual(self.guard.stat().st_ino, self.guard_stat.st_ino)
        self.assertEqual(self.guard.stat().st_mtime_ns, self.guard_stat.st_mtime_ns)
        self.assertEqual(stat.S_IMODE(self.guard.stat().st_mode), 0o644)
        self.assertEqual(self.guard.read_text(), self.guard_text)
        self.assertEqual(i.VAULT.stat().st_ino, self.inode)
        self.assertEqual(stat.S_IMODE(i.VAULT.stat().st_mode), 0o600)
        self.assertTrue(i.VAULT.read_bytes() == self.ciphertext)
        entries, pin = decode_vault(vault.Vault().unlock(self.password))
        self.assertTrue(entries == {b"a" * 32: self.entry} and pin == self.pin)
        for backup in i.BACKUPS.glob("installer-*"):
            records = m.validate_backup(backup)
            self.assertEqual({Path(r["path"]) for r in records}, m.managed_paths())
            names = {r["backup_file"] for r in records if r["exists"]}
            self.assertEqual({p.name for p in backup.iterdir()}, names | {"manifest.json"})

    def upgrade(self):
        with i.startup_guard():
            i.install(self.plan, upgrade=True)
        self.check_state(self.plan)
        self.assertFalse(self.override.exists())
        self.assertEqual((i.DEST / "version.py").read_text(), f'VERSION = "{i.VERSION}"\n')
        self.assertIn('USB_ID = "abcd:0123"', (i.DEST / "usb_manager.py").read_text())
        self.assertNotIn("APPLaunch.service", i.SERVICE.read_text())
        self.assertIn("ExecStopPost=/usr/bin/python3", i.SERVICE.read_text())
        backup, = i.BACKUPS.glob("installer-*")
        return backup

    def test_usb_id_required_before_system_checks(self):
        for args in ([], ["--upgrade"], ["--reinstall"], ["--dry-run"],
                     ["--usb-id", "1234:5678;echo"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["installer.py", *args]), \
                    patch.object(sys, "stderr", io.StringIO()) as errors, \
                    patch.object(i, "verify_package") as verify:
                with self.assertRaises(SystemExit) as exc:
                    i.main()
                self.assertEqual(exc.exception.code, 2)
                self.assertIn("--usb-id", errors.getvalue())
                verify.assert_not_called()

    def test_invalid_usb_id_rejected_before_rendering_files(self):
        for value in ("", "abcd", "0000:abcd", "FFFF:abcd", "abcd:0",
                      "abcd:abcd\n", "abcd:abcd'"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                i.build_files(self.info, value)

    def test_upgrade_and_rollback_preserve_newer_vault(self):
        backup = self.upgrade()
        self.entry["counter"] += 1
        self.pin["retries"] = 8
        self.save_state()
        m.rollback(backup, dry_run=True)
        self.check_state(self.plan)
        with i.startup_guard():
            m.rollback(backup, dry_run=False)
        self.check_state(self.old)

    def interrupt(self, operation, written):
        # Interrupt after all writes but before pending.json is removed.
        with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
            with i.startup_guard(), patch.object(
                i, "finish_transaction", side_effect=RuntimeError("synthetic interruption")
            ):
                operation()
        self.assertTrue(self.snapshot() == written)
        self.assertTrue(self.blocked.is_file() and i.pending_transaction().is_file())
        with self.assertRaises(RuntimeError):
            with i.startup_guard():
                self.fail("Concurrent maintenance was allowed")

    def recover(self, restored):
        with i.startup_guard(recover=True):
            m.recover_interrupted()
        self.check_state(restored)

    def test_interrupted_upgrade(self):
        self.interrupt(lambda: i.install(self.plan, True), self.plan)
        self.recover(self.old)

    def test_interrupted_rollback(self):
        backup = self.upgrade()
        self.interrupt(lambda: m.rollback(backup, False), self.old)
        self.recover(self.plan)

    def test_partial_recovery_can_be_retried(self):
        self.interrupt(lambda: i.install(self.plan, True), self.plan)
        pending = i.pending_transaction().read_bytes()
        write = i.atomic_write

        def fail_service_write(path, data, mode):
            if path == i.SERVICE:
                raise OSError("synthetic service write failure")
            write(path, data, mode)

        with self.assertRaisesRegex(OSError, "synthetic service write failure"):
            with patch.object(i, "atomic_write", side_effect=fail_service_write):
                with i.startup_guard(recover=True):
                    m.recover_interrupted()
        self.assertTrue(self.blocked.is_file())
        self.assertEqual(i.pending_transaction().read_bytes(), pending)
        self.assertEqual(self.override.read_bytes(), NATIVE_OVERRIDE)
        self.assertEqual(i.SERVICE.read_bytes(), self.plan[i.SERVICE][0])
        self.assertTrue(i.VAULT.read_bytes() == self.ciphertext)
        self.recover(self.old)


if __name__ == "__main__":
    unittest.main(buffer=True)
