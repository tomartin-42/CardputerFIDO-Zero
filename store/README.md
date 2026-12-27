# CardputerFIDO Store · local preview

This branch builds an experimental, unprivileged Debian package for Cardputer
Zero. It has not been submitted to the AppStore or tested on a device.
The reference firmware has not been verified to provide the required USB
interface. **Do not distribute this preview as a working USB key.**

## Build and inspect

Use an unprivileged Linux environment with Python 3.11 or later, the
[project test dependencies](../README.md#local-regression-tests), DejaVu
fonts and dpkg-deb. Run from the repository root.

```sh
python3 -I -B store/screens.py
python3 -I -B store/test_store.py
python3 -I -B store/build.py
dpkg-deb --info dist/cardputerfido-store_1.0~dev1_arm64.deb
dpkg-deb --contents dist/cardputerfido-store_1.0~dev1_arm64.deb
```

The build copies an explicit file list. It does not run the standalone
installer. The package has no maintainer scripts, sudoers rules, USB setup
scripts, udev rules or system services. APPLaunch starts the foreground
process as its normal user. The desktop entry and icon have distinct
filenames so they do not overwrite the standalone integration.

The store build uses a private directory under the user's home,
`~/.local/share/cardputerfido-store/`, with its own single-instance lock.
It never imports the standalone vault. Removal leaves the per-user files
in place. Other software running as that same user can access those files.
Use disposable accounts and a separate test password only.

## Platform requirements and open questions

The launcher account needs access to the display, backlight, keyboard and
an already configured FIDO HID device. The preview checks this proposed
platform interface, which is not an established Cardputer Zero API.

- The OS owns and manages a dedicated active gadget at
  `/sys/kernel/config/usb_gadget/cardputerfido-store` with an authorized
  VID:PID. The application cannot configure or switch USB modes.
- Its `configs/c.1/hid.usb0` link points to `functions/hid.usb0`. The app
  needs read access to the UDC, function device number, report length and
  report descriptor. The report must match the project's 64-byte FIDO HID
  format. The corresponding character device must allow read/write access.
- The OS must provide exclusive endpoint access and handle USB activation,
  disconnect, session cleanup and restoration. The application takes an
  advisory lock and closes its file descriptors. It never writes configfs.
- If the checks fail, the application reports USB unavailable before
  prompting for a password. Do not grant broad access to USB gadgets or
  other HID devices to make this work.

Before submitting, ask the platform maintainers whether they support a
dedicated FIDO endpoint or a managed USB service. Confirm the assigned
identifiers and coordinate the endpoint lifecycle. Test on an isolated
device with disposable state, including installation, upgrade and removal,
USB enumeration, FIDO2, U2F, cancellation, disconnect, forced exit, idle
lock and return to APPLaunch. Verify the original USB owner after each run.
The standalone installation, launcher and recovery tests do not cover this
package.

## Store listing

`app-builder.json` contains proposed metadata for the developer portal.
The two PNGs are UI renders with synthetic data. The share code is a
proposal. Recheck availability before submission. The public default
branch currently describes the standalone distribution. Confirm the source
link points to the exact store build before submitting a package.
