# CardputerFIDO

**App Store preview · 1.0-dev**

For the unprivileged Debian package, see [Store build and limitations](store/README.md).
USB operation requires a dedicated interface provided by the platform and
has not been verified on stock firmware. Do not use the installation or
update scripts below for this package.

## Standalone build

**USB identifier assignment is pending.** This source package has no
default USB vendor or product ID. You can run the local regression tests
without USB hardware. Installation requires an authorized VID:PID pair.

CardputerFIDO turns an M5Stack Cardputer Zero into a USB security key
for FIDO2 (CTAP 2.0) and U2F (CTAP1). It supports discoverable passkeys,
a FIDO PIN and on-device credential management.

**Use disposable test accounts and keep another way to sign in.** Avoid
important accounts and never rely on this device as your only factor.
CardputerFIDO has no independent security audit or FIDO certification.

## Using the security key

1. Open **CardputerFIDO** in APPLaunch and select **Start USB Security Key**.
2. Unlock the vault on the Cardputer. On first use, choose a master password
   of at least 12 characters. If you expected an existing vault and are
   asked to create one, stop and check the installation.
3. Choose the USB security key on the host. If prompted, enter the FIDO
   PIN on the host. The vault password stays on the Cardputer.
4. Review the request on the device. Press **ENTER** to approve or **ESC**
   to reject. U2F supplies an application hash, which cannot identify a
   website by name.
5. From the USB waiting screen, tap **ESC** to return to the menu and lock
   the vault. In the menu, hold **ESC** for two seconds to exit to APPLaunch.
   The progress bar resets if you release the key early.

Use **Manage Credentials** to review stored credentials and **Lock Vault**
to lock manually. The vault also locks after inactivity.

## Reference platform

The reference device runs Debian 13 on an ARM64 Raspberry Pi Compute
Module 0 with Python 3.13, systemd, APPLaunch and Linux USB gadget support.
Other platforms have not been validated.

The installer expects one USB device controller with the original
`cp0hid` gadget active and no existing `cardputerfido` gadget. Another
gadget occupying the controller prevents startup. Even an unbound gadget
can reserve HID functions needed by CardputerFIDO. Check the original
USB configuration before changing it.

### Known USB conflict with P4wnP1

On the reference device, stopping P4wnP1 left `mame82_gadget` attached
to the USB controller. After detachment, that gadget and `cp0hid` still
reserved two HID functions each. Creating the FIDO HID function then
failed with `ENODEV`. An installation preview checks controller ownership
but does not test whether another HID function can be allocated.

Before installation, upgrade or USB testing, check which gadget owns
the controller and which HID functions remain allocated. Record the
original service and USB state. If P4wnP1 controls USB or the device
has no spare HID capacity, pause until you have a reversible plan.
CardputerFIDO does not manage P4wnP1 or restore its configuration.
After testing, verify the original USB owner, keyboard, mouse and
service state.

## USB identifiers

Use only a USB vendor ID and product ID that you have permission to use
for this device. If you have no authorized pair, stop before installation.
The installer checks the format only. It cannot verify permission.

Replace `VID:PID` in the commands below with four hexadecimal digits for
each field, separated by a colon, without `0x` prefixes. Use the same
pair for the preview and the actual operation. Supply it again on every
upgrade or reinstall. Changing the pair may affect host device recognition
and access rules. Rollback restores the identifiers in the older program
files, so check that they are still appropriate before rollback.

## Installing a trusted package

Use a reviewed package from a trusted source. Check its archive digest
against a trusted copy before extraction. Stage the files in a separate
root-owned directory such as `/opt/CardputerFIDO-1.0-dev`. The package
files, directories and their ancestors must be owned by root and must
deny group and other write access. Never run privileged scripts from a
user-writable checkout or home directory.

Run the following commands from the package directory. The installed
application lives in `/opt/cardputerfido`. The manifest checks file
integrity but cannot establish who published the package.

```sh
sudo sha256sum --check --strict SHA256SUMS
sudo ./install.sh --dry-run --usb-id VID:PID
```

Review the detected hardware, APPLaunch user, missing dependencies and
file plan. Add `--user USERNAME` to the preview and installation commands
if automatic user selection fails. The installer can install missing
Debian packages. For a fresh installation, run
`sudo ./install.sh --usb-id VID:PID`.

## Updating from 0.9.5

Exit CardputerFIDO before maintenance. Check for the
[P4wnP1 conflict](#known-usb-conflict-with-p4wnp1), then run the
preview and review the plan before applying the update.

```sh
sudo ./update.sh --dry-run --usb-id VID:PID
sudo ./update.sh --usb-id VID:PID
```

The service now leaves APPLaunch running. The installer backs up the
recognized `native-launcher.conf` override with the old service unit
and removes the override during migration. An unknown override stops
the update for manual review. Keep the maintenance guard in place.

The update preserves the encrypted vault, including the FIDO PIN state.
A successful preview checks the installation plan. It does not exercise
a live upgrade or rollback.

## Maintenance and recovery

Run `sudo ./diagnostics.sh` to check the installation. Exit the application
before changing installed files. Replace `BACKUP_PATH` with the directory
reported by the backup listing.

### Rollback

```sh
sudo ./rollback.sh --list
sudo ./rollback.sh --backup BACKUP_PATH --dry-run
sudo ./rollback.sh --backup BACKUP_PATH
```

Rollback restores the application and the recorded launcher override
state. Automatic rollback refuses a service backup that lacks override
state. Installer backups exclude the vault. Rollback keeps the current
credentials, counters and PIN state, including changes made after the
backup.

### Interrupted maintenance

Leave the maintenance markers in place. Check the state under
`/var/lib/cardputerfido-maintenance` and choose the matching recovery path.

| State | Action |
| --- | --- |
| `pending.json` exists | Run `sudo ./rollback.sh --recover` to restore the files recorded for the interrupted operation. |
| Only `blocked` exists | Run `sudo ./rollback.sh --recover --backup BACKUP_PATH` with a complete matching snapshot. |
| Neither marker exists | Use diagnostics to investigate any startup failure. |

With only `blocked`, recovery checks the presence, contents and permissions
of all managed files against the snapshot before releasing the guard.
If verification fails, investigate the mismatch and leave the guard in
place. Neither recovery path restores an older vault.

### Uninstall and reinstall

Preview removal with `sudo ./uninstall.sh --dry-run`. Run
`sudo ./uninstall.sh` to remove managed application and integration files.
The encrypted vault and maintenance backups remain. To reinstall with
the preserved vault, run `sudo ./install.sh --reinstall --usb-id VID:PID`.

## Security and protocol behavior

- The vault uses AES-256-GCM and a key derived with scrypt. FIDO PIN retry
  state persists across sessions. A privileged operating system compromise
  can expose credentials. The device provides no hardware-backed key
  isolation or protection against vault rollback.
- Registration and ordinary authentication require physical confirmation.
  CTAP2 requests with an explicit credential list and `up=false` can
  produce a silent assertion with the user-presence flag clear. This can
  reveal whether a specified credential exists. Silent discoverable
  assertions are rejected.
- During confirmation, `CTAPHID_CANCEL` on the active CTAP2 channel
  cancels the request. `CTAPHID_INIT` on the same channel resynchronizes
  it. Cancellation cannot interrupt signing or storage after approval.
  U2F ignores `CTAPHID_CANCEL`.
- A USB session supports up to 1,024 allocated CTAPHID channels. Exit
  and re-enter USB mode to reset the allocation.

## Validation and remaining work

Supervised tests on an isolated reference installation covered FIDO2,
U2F, PIN persistence, browser passkeys, return to APPLaunch and USB
recovery after forced process termination. A physical USB probe confirmed
the cancellation response and channel reuse. After a browser cancellation,
the next assertion showed the expected counter and presence and verification
flags. The original public key was unavailable for an independent signature
check on that assertion. These checks used disposable credentials.

Local tests reproduced the 31 managed files of the reference 0.9.5
installation and exercised upgrade, rollback and recovery with a
synthetic vault. The reference device was upgraded from 0.9.5 to an
earlier 1.0-dev build and opened the locked menu.

In an isolated menu test on the reference device, a single two-second
ESC hold selected Exit with the screen awake, dimmed and asleep. The
tester confirmed that the full menu and progress bar were visible.
APPLaunch was paused for this test.

In a separate test launched from the native test icon, a short ESC
press kept the menu open. A two-second hold returned directly to
APPLaunch without a splash screen. The launcher kept the same process
ID during this test. It had restarted earlier for an unknown reason.
Both tests used an isolated menu with a simulated locked vault.

Physical rollback of the upgrade, a fresh installation on
a second device and recovery after sudden power loss remain unverified.

The physical USB tests used an earlier development configuration.
The new installer option and USB enumeration with the final identifiers
still need validation on the reference device.

### Local regression tests

Run as an unprivileged user in a Python virtual environment with
`cbor2`, `cryptography`, `evdev`, `numpy`, `Pillow` and `fido2` installed.
The protocol suite skips its Python FIDO2 client test if `fido2` is absent.
One transport test requires a local Unix socket pair.

```sh
(
    for test in tests/test_*.py; do
        python -B "$test" || exit 1
    done
)
```

For the upgrade scenarios alone, run `python -B tests/test_upgrade.py -v`.
The packaged test builds a synthetic 0.9.5 layout in a temporary directory.
It checks the launcher override, persistent startup guard, file permissions,
rollback and recovery retries with a disposable encrypted vault. Ownership
checks, service queries and external commands are mocked. The original
0.9.5 application files are excluded from the package.

## License

CardputerFIDO is distributed under the [MIT License](LICENSE).
