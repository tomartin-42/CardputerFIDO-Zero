"""Run only as a regular user. All hardware and state are synthetic."""
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build


class StoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.deb = build.build(cls.root)
        subprocess.run(["dpkg-deb", "-x", cls.deb, cls.root], check=True)
        sys.path.insert(0, str(cls.root / build.LIB))
        import entry, usb_manager, app, vault
        cls.entry, cls.usb, cls.app, cls.vault = entry, usb_manager, app, vault

    def test_payload_and_reproducibility(self):
        self.assertEqual(self.deb.read_bytes(), build.build(self.root / "again").read_bytes())
        for flag, expected in [
            ("--ctrl-tarfile", {"control"}),
            ("--fsys-tarfile", {str(p) for p in build.package_files()} | {"usr/bin/" + build.NAME}),
        ]:
            stream = subprocess.check_output(["dpkg-deb", flag, self.deb])
            with tarfile.open(fileobj=io.BytesIO(stream)) as tar:
                seen = set()
                for member in tar:
                    self.assertEqual((member.uid, member.gid), (0, 0))
                    self.assertFalse(member.mode & 0o6022)
                    if member.isdir():
                        continue
                    self.assertTrue(member.isfile())
                    seen.add(member.name.removeprefix("./"))
                self.assertEqual(seen, expected)
        self.assertNotIn(b"sudo", (self.root / "usr/bin" / build.NAME).read_bytes())
        self.assertEqual(Path(self.usb.__file__).read_bytes(),
                         (build.ROOT / "store/usb_manager.py").read_bytes())

    def test_unavailable_interface_does_not_prompt(self):
        with patch.object(self.usb, "GADGET", self.root / "absent"), \
                patch.object(self.app, "main_menu", side_effect=[0, 5]), \
                patch.object(self.app, "unlock") as unlock, \
                patch.object(self.app, "show_message") as message:
            self.app.main(self.usb.available)
            unlock.assert_not_called()
            self.assertEqual(message.call_args.args[0], "USB unavailable")

    def test_private_state_and_second_instance(self):
        before = os.umask(0o077)
        self.addCleanup(os.umask, before)
        home = self.root / "user"
        with patch.object(self.entry.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=home)), \
                patch.object(self.entry.signal, "signal"), patch.object(self.vault, "VAULT", None), \
                patch.object(self.app, "main") as main:
            def check(usb_preflight):
                self.assertIs(usb_preflight, self.usb.available)
                path = self.vault.VAULT
                self.assertEqual(path, home / ".local/share/cardputerfido-store/credentials.enc")
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                with self.assertRaises(BlockingIOError):
                    self.entry.run()
            main.side_effect = check
            self.entry.run()
            main.assert_called_once()
            self.vault.VAULT.symlink_to(home / "missing")
            with self.assertRaises(PermissionError):
                self.entry.run()
            self.vault.VAULT.parent.chmod(0o755)
            with self.assertRaises(PermissionError):
                self.entry.state_directory()

    def test_transport_closes_only_its_duplicate(self):
        import cardputerfido as transport
        with tempfile.TemporaryFile() as endpoint, patch.object(transport, "get_pin_state"), \
                patch.object(transport, "ClientPinHandler"), patch.object(transport, "find_keyboard"), \
                patch.object(transport, "Navigation", side_effect=RuntimeError), \
                patch.object(os, "dup", wraps=os.dup) as dup, \
                patch.object(os, "close", wraps=os.close) as close:
            with self.assertRaises(RuntimeError):
                transport.run_fido(endpoint.fileno())
            dup.assert_called_once_with(endpoint.fileno())
            close.assert_called_once()
            os.fstat(endpoint.fileno())
            with self.assertRaises(OSError):
                os.fstat(close.call_args.args[0])

    def test_reject_root(self):
        with patch.object(os, "geteuid", return_value=0), self.assertRaises(PermissionError):
            self.entry.state_directory()

    def test_only_matching_bound_fido_interface(self):
        base = self.root / "gadget"
        fn = base / "functions/hid.usb0"
        fn.mkdir(parents=True)
        config = base / "configs/c.1"
        config.mkdir(parents=True)
        (config / "hid.usb0").symlink_to(fn)
        (base / "UDC").write_text("mock-controller")
        (fn / "report_length").write_text("64")
        (fn / "dev").write_text("235:9")
        (fn / "report_desc").write_bytes(b"keyboard")
        node = self.root / "hidg9"
        node.touch()
        with patch.multiple(self.usb, GADGET=base, DEV=self.root):
            self.assertFalse(self.usb.available())
            (fn / "report_desc").write_bytes(self.usb.REPORT)
            self.assertFalse(self.usb.available())  # Regular files are rejected.
            info = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=os.makedev(235, 9))
            with patch.object(Path, "lstat", return_value=info), \
                    patch.object(os, "open", return_value=42), patch.object(os, "fstat", return_value=info), \
                    patch.object(os, "close") as close, patch.object(self.usb.fcntl, "flock"):
                with self.usb.USBManager() as fd:
                    self.assertEqual(fd, 42)
                close.assert_called_once_with(42)
                info.st_rdev = os.makedev(235, 8)
                self.assertFalse(self.usb.available())
            (base / "UDC").write_text("")
            self.assertFalse(self.usb.available())


if __name__ == "__main__":
    unittest.main()
