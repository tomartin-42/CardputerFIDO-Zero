"""Build the unprivileged arm64 preview without running the installer."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "app-builder.json").read_text())
NAME = "cardputerfido-store"
VERSION = CONFIG["version"]
MODULES = (
    "app", "app_events", "cardputerfido", "client_pin", "client_pin_handler",
    "credential_manager", "credentials", "ctap_validation", "display", "menu",
    "navigation", "password_ui", "pin_state", "power", "presence", "safe_cbor",
    "u2f", "user_verification", "vault", "vault_format", "version",
)
LIB = Path("usr/lib") / NAME
LAUNCH = Path("usr/share/APPLaunch")


def package_files():
    files = {LIB / (name + ".py"): ROOT / "app" / (name + ".py") for name in MODULES}
    files.update({
        LIB / "entry.py": ROOT / "store/entry.py",
        LIB / "usb_manager.py": ROOT / "store/usb_manager.py",
        LAUNCH / "applications" / (NAME + ".desktop"): ROOT / "store" / (NAME + ".desktop"),
        LAUNCH / "share/images" / (NAME + ".png"): ROOT / "integration/cardputerfido.png",
        Path("usr/share/doc") / NAME / "copyright": ROOT / "LICENSE",
    })
    return files


def build(output):
    if os.geteuid() == 0:
        raise PermissionError("Build as an unprivileged user")
    if CONFIG["package_name"] != NAME or VERSION != "1.0~dev1":
        raise ValueError("Check store package name and version")
    output.mkdir(parents=True, exist_ok=True)
    deb = output / f"{NAME}_{VERSION}_arm64.deb"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "pkg"
        for target, source in package_files().items():
            if source.is_symlink() or not source.is_file() or ROOT not in source.resolve().parents:
                raise ValueError(f"Unexpected source: {source}")
            data = source.read_bytes()
            if source.suffix == ".py":
                compile(data, str(source), "exec")
            (root / target.parent).mkdir(parents=True, exist_ok=True)
            (root / target).write_bytes(data)
        exe = root / "usr/bin" / NAME
        exe.parent.mkdir()
        exe.write_text("#!/bin/sh\nexec /usr/bin/python3 -I -B /usr/lib/cardputerfido-store/entry.py\n")
        size = sum((p.stat().st_size + 1023) // 1024 for p in root.rglob("*") if p.is_file())
        (root / "DEBIAN").mkdir()
        (root / "DEBIAN/control").write_text(f"""Package: {NAME}
Version: {VERSION}
Architecture: arm64
Section: utils
Priority: optional
Installed-Size: {size}
Maintainer: tomartin <85077285+tomartin-42@users.noreply.github.com>
Homepage: {CONFIG['store']['source_repo']}
Depends: python3 (>= 3.11), python3-cbor2, python3-cryptography, python3-evdev, python3-numpy, python3-pil, fonts-dejavu-core
Description: Experimental FIDO2 and U2F authenticator for Cardputer Zero
 Requires a dedicated, platform-managed FIDO HID interface.
 For disposable test accounts only.
""")
        for p in [root, *root.rglob("*")]:
            p.chmod(0o755 if p.is_dir() or p == exe else 0o644)
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, deb],
                       check=True, env=dict(os.environ, SOURCE_DATE_EPOCH="1798329600"))
    return deb


if __name__ == "__main__":
    build(ROOT / "dist")
