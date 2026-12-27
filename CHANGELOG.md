# Changelog

## 1.0-dev (unreleased)

### Cardputer Zero AppStore preview

- Build a separate arm64 Debian package that runs under the launcher user.
- Keep the preview vault and desktop entry separate from the standalone build.
- Require an existing dedicated FIDO HID interface. Stock firmware support
  and physical USB operation remain unverified.

### Distribution

- Include the MIT license in the package and verify it during installation.
- Remove the provisional USB identifiers. Require an explicit `--usb-id VID:PID`
  for installation, upgrade, reinstall and preview. Check the configured
  pair before disconnecting the original USB gadget.

### Main menu

- Show progress while holding ESC to exit. Detect ESC held when the menu
  opens and keep the original two-second timer on duplicate key presses.

### Known limitation

- P4wnP1 can retain the USB controller or reserve HID functions after
  its service stops. Check both before using CardputerFIDO on a shared
  device. Automatic switching between the two applications is unsupported.

### USB and authentication

- Handle CTAPHID cancellation during physical confirmation. A cancelled
  CTAP2 request returns `0x2D` and the channel can accept another request.
- Resynchronize an active channel on INIT, bound HID writes and limit
  channel allocation to 1,024 per USB session.
- Correct the U2F authentication prompt and limit diagnostic details
  when physical confirmation fails.
- Select one matching credential for an explicit CTAP2 allow list. Reject
  silent discoverable assertions and preserve the presence flag behavior
  for silent requests with an explicit list.
- Recheck PIN authorization after physical confirmation and validate
  stored credential fields and P-256 keys when unlocking the vault.

### Installation and recovery

- Keep APPLaunch running during a security key session. Migrate the
  recognized native launcher override during upgrade and restore its
  recorded state during rollback.
- Check the original USB controller after restoration and report USB
  recovery failures to systemd.
- Enforce maintenance markers on direct application startup. Allow
  recovery from a lone startup block after verifying a complete matching
  snapshot.
- Restrict installation to the package allowlist and exclude the encrypted
  vault from new maintenance backups. The vault format is unchanged.

### Tests

- Add protocol regressions for cancellation, channel reuse, physical
  presence, PIN handling and credential validation.
- Exercise the full installation plan with a synthetic 0.9.5 layout,
  including interrupted upgrades, interrupted rollbacks and recovery
  retries that preserve the current encrypted vault.

## 0.9.5 - Automated Installer

- Automated hardware compatibility detection.
- Dependency detection and installation.
- SHA256 package integrity verification.
- Explicit application module allowlist.
- Installation and upgrade commands.
- Non-destructive uninstallation.
- Reinstallation with preserved credentials.
- Application rollback without vault restoration.
- Backup integrity verification.
- Persistent maintenance transaction tracking.
- Interrupted maintenance recovery.
- Automatic service startup protection.
- System diagnostics.
- Installation lifecycle regression tests.

## 0.9.4 - UI, Power and Security Management

- English user interface.
- Optimized framebuffer rendering with NumPy.
- Improved password input performance.
- Two-second ESC exit control.
- Display dimming and sleep.
- Automatic and manual vault locking.
- PIN token invalidation.
- Single-instance protection.
- Independent systemd service.
- Native APPLaunch integration.
- USB recovery after process termination.

## 0.9.3 - U2F Compatibility

- CTAP1 / U2F registration and authentication.
- Persistent U2F signature counters.
- U2F credential storage and management.
- USB HID transport improvements.

## 0.9.2 - Discoverable Credentials

- Resident credentials.
- Passkey registration and authentication.
- Multiple credential selection.
- GetNextAssertion support.
- Persistent signature counters.

## 0.9.1 - PIN Security

- CTAP PIN protocol support.
- Persistent PIN retry counters.
- Temporary and permanent PIN blocking.
- Encrypted vault improvements.
- Input validation and regression tests.

## 0.9.0 - Initial FIDO2 Implementation

- Basic USB FIDO2 authenticator.
- Credential registration and authentication.
- Physical user presence.
- Encrypted credential storage.
