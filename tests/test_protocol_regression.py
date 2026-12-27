import sys
import tempfile
import importlib.util
import io
import socket
import struct
from contextlib import redirect_stdout
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import cardputerfido
import credentials
import display
import menu
import navigation
import power
import u2f
import presence
import app as application
import cbor2
import vault
import usb_manager
import ctap_validation
from client_pin import PinProtocolV1
from client_pin_handler import ClientPinHandler
from pin_state import PinState
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from vault_format import default_pin_state


def hid_packet(cid, command, payload=b''):
    return (struct.pack('>IBH', cid, command, len(payload)) + payload).ljust(64, b'\0')


class ProtocolRegression(unittest.TestCase):
    def run_menu_events(self, held, events, idle=0):
        device = Mock()
        device.active_keys.return_value = [navigation.ecodes.KEY_ESC] if held else []
        timeline = iter(events)
        frames = []

        def wait(*args):
            now, value = next(timeline)
            clock.return_value = now
            if value is None:
                return [], [], []
            device.read_one.return_value = SimpleNamespace(
                type=navigation.ecodes.EV_KEY, code=navigation.ecodes.KEY_ESC, value=value)
            return [device], [], []

        with patch.object(menu, 'find_keyboard', return_value=device), \
             patch.object(menu, 'render', side_effect=frames.append), \
             patch.object(power, 'last_activity', -idle), \
             patch.object(power, 'screen_state', 'awake'), \
             patch.object(power, 'get_brightness', return_value=power.DEFAULT_BRIGHTNESS), \
             patch.object(power, 'set_brightness') as brightness, \
             patch.object(navigation, 'check_vault_timeout'), \
             patch.object(navigation, 'touch_vault'), \
             patch.object(navigation.time, 'monotonic', return_value=0) as clock, \
             patch.object(navigation.select, 'select', side_effect=wait):
            self.assertEqual(menu.main_menu(), menu.OPTIONS.index('Exit'))
            self.assertEqual(clock.return_value, events[-1][0])
            self.assertEqual(power.screen_state, 'awake')
            if idle:
                initial = 0 if idle >= power.SLEEP_TIMEOUT else power.DIM_BRIGHTNESS
                self.assertEqual(brightness.call_args_list,
                                 [call(initial), call(power.DEFAULT_BRIGHTNESS)])
        device.ungrab.assert_called_once()
        device.close.assert_called_once()
        return frames

    def test_menu_escape_after_wake_and_repeated_events(self):
        frames = self.run_menu_events(False, [
            (0, 1), (0.5, 2), (1.5, 1), (1.99, None), (2, None)],
            idle=power.SLEEP_TIMEOUT)
        self.assertNotEqual(frames[0].getpixel((115, 160)), frames[1].getpixel((115, 160)))
        self.assertNotEqual(frames[1].getpixel((300, 160)), frames[-1].getpixel((300, 160)))

    def test_menu_escape_single_hold_across_screen_states(self):
        for idle in (0, power.DIM_TIMEOUT, power.SLEEP_TIMEOUT):
            with self.subTest(idle=idle):
                self.run_menu_events(False, [(0, 1), (1.99, None), (2, None)], idle)

    def test_menu_escape_already_down_at_grab(self):
        self.run_menu_events(True, [(0.8, 2), (1.99, None), (2, None)])

    def test_menu_short_escape_resets_progress(self):
        frames = self.run_menu_events(False, [
            (0, 1), (1.8, 0), (1.9, 1), (2.1, None), (3.8, None), (4, 0)])
        self.assertEqual(frames[0].tobytes(), frames[2].tobytes())

    def test_explicit_allowlist_selects_one_credential(self):
        key = ec.generate_private_key(ec.SECP256R1())
        entry = {'private_key': key, 'rp': 'example.test', 'user': {'id': b'user'},
                 'counter': 0, 'resident': False, 'protocol': 'fido2'}
        entries = {b'a': dict(entry), b'b': dict(entry)}
        request = {1: 'example.test', 2: b'h' * 32,
                   3: [{'id': cid, 'type': 'public-key'} for cid in entries]}
        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False, is_set=False))
        with patch.dict(credentials.credentials, entries, clear=True), \
             patch.object(credentials, 'save_credentials'), \
             patch.object(credentials, 'confirm_presence', return_value=True):
            response = credentials.get_assertion(cbor2.dumps(request), None, handler)
            decoded = cbor2.loads(response[1:])
            self.assertEqual(decoded[1]['id'], b'a')
            self.assertNotIn(5, decoded)
            self.assertIsNone(credentials.assertion_state)

    def test_expired_pin_token_after_presence_cannot_sign(self):
        cid = b'x' * 32
        entry = {'private_key': ec.generate_private_key(ec.SECP256R1()),
                 'rp': 'example.test', 'user': {'id': b'user'}, 'counter': 0,
                 'resident': False, 'protocol': 'fido2'}
        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False, is_set=True),
                                  verify_pin_auth=Mock(return_value=False))
        request = {1: 'example.test', 2: b'h' * 32,
                   3: [{'id': cid, 'type': 'public-key'}], 6: b'p' * 16, 7: 1}
        with patch.dict(credentials.credentials, {cid: entry}, clear=True), \
             patch.object(credentials, 'verify_user', return_value=(0, True)), \
             patch.object(credentials, 'confirm_presence', return_value=True), \
             patch.object(credentials, 'save_credentials') as save:
            self.assertEqual(credentials.get_assertion(cbor2.dumps(request), None, handler), b'\x33')
            self.assertEqual(entry['counter'], 0)
            save.assert_not_called()
            registration = {1: b'h' * 32, 2: {'id': 'example.test'},
                            3: {'id': b'user'}, 4: [{'type': 'public-key', 'alg': -7}],
                            8: b'p' * 16, 9: 1}
            self.assertEqual(credentials.make_credential(cbor2.dumps(registration), None, handler), b'\x33')
            self.assertEqual(set(credentials.credentials), {cid})
            save.assert_not_called()

    def test_hid_channel_allocation_is_bounded(self):
        with patch.object(cardputerfido, 'channels', {1, 2}), \
             patch.object(cardputerfido, 'MAX_CHANNELS', 2), \
             patch.object(cardputerfido, 'send') as send:
            cardputerfido.process(42, cardputerfido.BROADCAST, 0x86, b'n' * 8, None)
            send.assert_called_once_with(42, cardputerfido.BROADCAST, 0xbf, b'\x06')
            self.assertEqual(cardputerfido.channels, {1, 2})

    def test_python_fido2_client_with_synthetic_transport(self):
        try:
            from fido2.ctap2 import Ctap2
            from fido2.hid import CAPABILITY
        except ImportError:
            self.skipTest('python-fido2 is not installed')

        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False, is_set=False))

        class Device:
            capabilities = CAPABILITY.CBOR

            def call(self, cmd, data=b'', *args, **kwargs):
                responses = []
                def send(_fd, _cid, command, payload):
                    if command == 0x90:
                        responses.append(payload)
                with patch.object(cardputerfido, 'send', side_effect=send):
                    cardputerfido.process(42, 1, 0x90, data, handler)
                return responses[-1]

        with patch.dict(credentials.credentials, {}, clear=True), \
             patch.object(credentials, 'save_credentials'), \
             patch.object(credentials, 'confirm_presence', return_value=True), \
             patch.object(cardputerfido, 'show_ready'), \
             patch.object(cardputerfido.time, 'sleep'):
            client = Ctap2(Device())
            registration = client.make_credential(
                b'h' * 32, {'id': 'example.test', 'name': 'Example'},
                {'id': b'user', 'name': 'Synthetic'},
                [{'type': 'public-key', 'alg': -7}])
            cid = registration.auth_data.credential_data.credential_id
            assertion = client.get_assertion(
                'example.test', b'g' * 32, [{'type': 'public-key', 'id': cid}])
            self.assertTrue(assertion.auth_data.is_user_present())
            self.assertEqual(assertion.credential['id'], cid)
            registration.auth_data.credential_data.public_key.verify(
                assertion.auth_data + b'g' * 32, assertion.signature)

    def test_no_usb_access_without_configured_identity(self):
        self.assertEqual(usb_manager.USB_ID, "")
        manager = usb_manager.USBManager()
        with patch.object(usb_manager.os, "geteuid", return_value=0), \
                patch.object(manager, "get_udc", side_effect=AssertionError), \
                patch.object(usb_manager.subprocess, "run") as run:
            for value in ("", "ffff:0001", "0000:abcd", "abcd:abcd\n"):
                with patch.object(usb_manager, "USB_ID", value), self.assertRaisesRegex(
                        RuntimeError, "VID:PID"):
                    manager.start()
            run.assert_not_called()

    def test_configured_usb_identity_passed_to_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            original = base / "cp0hid"
            original.mkdir()
            (original / "UDC").write_text("test-controller")
            manager = usb_manager.USBManager()
            with patch.multiple(usb_manager, BASE=base, ORIGINAL=original,
                                FIDO=base / "test", USB_ID="abcd:0123"), \
                    patch.object(usb_manager.os, "geteuid", return_value=0), \
                    patch.object(usb_manager.subprocess, "run") as run, \
                    patch.object(manager, "get_hid_devices", side_effect=[set(), {"mock-hid"}]):
                with manager as device:
                    self.assertEqual(device, "mock-hid")
                run.assert_called_once_with(
                    ["bash", str(usb_manager.APP_DIR / "setup-usb.sh"), "abcd:0123"], check=True)
                self.assertEqual((original / "UDC").read_text().strip(), "test-controller")

    def test_usb_manager_detects_incorrect_restored_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'original'
            original.mkdir()
            (original / 'UDC').write_text('unexpected-controller')
            manager = usb_manager.USBManager()
            manager.original_udc = 'expected-controller'
            with patch.object(usb_manager, 'ORIGINAL', original), \
                 patch.object(usb_manager, 'FIDO', root / 'fido'):
                with self.assertRaises(RuntimeError):
                    manager.stop()
            self.assertEqual(manager.original_udc, 'expected-controller')

    def test_synthetic_pin_protocol_and_persistent_retry_state(self):
        persisted = []
        boot = '00000000-0000-0000-0000-000000000001'
        state = PinState(default_pin_state(), lambda value: persisted.append(dict(value)), boot_id=boot)
        handler = ClientPinHandler(state)
        peer = PinProtocolV1()
        shared = peer.derive_shared_secret(handler.protocol.get_public_key())
        self.assertEqual(shared, handler.protocol.derive_shared_secret(peer.get_public_key()))
        invalid_key = dict(peer.get_public_key())
        invalid_key[-1] = True
        with self.assertRaises(ValueError):
            handler.protocol.derive_shared_secret(invalid_key)
        encrypted = peer.encrypt(shared, b'1234' + bytes(60))
        request = {1: 1, 2: 3, 3: peer.get_public_key(),
                   4: peer.authenticate(shared, encrypted), 5: encrypted}
        self.assertEqual(handler.handle(cbor2.dumps(request)), b'\x00')
        wrong = peer.encrypt(shared, bytes(16))
        request = {1: 1, 2: 5, 3: peer.get_public_key(), 6: wrong}
        self.assertEqual(handler.handle(cbor2.dumps(request)), b'\x31')
        self.assertEqual(persisted[-1]['retries'], 7)
        shared = peer.derive_shared_secret(handler.protocol.get_public_key())
        request[6] = peer.encrypt(shared, state.hash_pin('1234'))
        result = handler.handle(cbor2.dumps(request))
        self.assertEqual(result[0], 0)
        token = peer.decrypt(shared, cbor2.loads(result[1:])[2])
        self.assertEqual(state.retries, 8)
        digest = b'h' * 32
        auth = peer.authenticate(token, digest)
        self.assertTrue(handler.verify_pin_auth(digest, auth, 1))
        handler.token_expires_at = 0
        self.assertFalse(handler.verify_pin_auth(digest, auth, 1))
        self.assertIsNone(handler.pin_token)

        for expected in (0x31, 0x31, 0x34):
            self.assertEqual(state.verify_hash(bytes(16)), expected)
        self.assertEqual(state.retries, 5)
        reboot = PinState(dict(state.state), lambda value: persisted.append(dict(value)),
                          boot_id='00000000-0000-0000-0000-000000000002')
        self.assertEqual(reboot.status(), 0)
        self.assertEqual(reboot.retries, 5)
        reboot.persist = Mock(side_effect=OSError('synthetic failure'))
        with self.assertRaises(OSError):
            reboot.verify_hash(reboot.hash_pin('1234'))
        self.assertTrue(reboot.storage_failed)
        with self.assertRaises(RuntimeError):
            reboot.status()

    def test_ctap_options_are_scoped_to_the_command(self):
        make = {1: b'h' * 32, 2: {'id': 'example.test'},
                3: {'id': b'user'}, 4: [{'type': 'public-key', 'alg': -7}]}
        get = {1: 'example.test', 2: b'h' * 32}
        for value in (True, False):
            self.assertEqual(ctap_validation.validate_make_credential(dict(make, **{}) | {7: {'up': value}}), 0x2c)
            self.assertEqual(ctap_validation.validate_get_assertion(dict(get, **{}) | {5: {'rk': value}}), 0x2c)
        self.assertEqual(ctap_validation.validate_get_assertion(get | {5: {'up': False}}), 0)
        self.assertEqual(ctap_validation.validate_make_credential(make | {7: {'rk': False}}), 0)
        self.assertEqual(ctap_validation.validate_make_credential(make | {7: {'unknown': True}}), 0)

    def test_cancel_before_enter_prevents_registration_and_signature(self):
        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False, is_set=False))
        make = {1: b'h' * 32, 2: {'id': 'example.test'}, 3: {'id': b'user'},
                4: [{'type': 'public-key', 'alg': -7}]}
        get = {1: 'example.test', 2: b'h' * 32, 3: [{'type': 'public-key', 'id': b'a'}]}
        entry = {'rp': 'example.test', 'user': {'id': b'user'}, 'counter': 2,
                 'private_key': Mock()}
        enter = SimpleNamespace(type=presence.ecodes.EV_KEY, code=presence.ecodes.KEY_ENTER, value=1)
        for command, request in ((1, make), (2, get), (2, get | {6: b''})):
            keyboard = Mock()
            keyboard.active_keys.return_value = []
            keyboard.read.side_effect = [BlockingIOError(), [enter]]
            with self.subTest(command=command, pin_probe=6 in request), \
                 patch.dict(credentials.credentials, {b'a': entry}, clear=True), \
                 patch.object(credentials, 'save_credentials') as save, \
                 patch.object(presence, 'find_keyboard', return_value=keyboard), \
                 patch.object(presence, 'check_vault_timeout'), \
                 patch.object(presence, 'show_request', return_value=True), \
                 patch.object(presence, 'show_result') as result, \
                 patch.object(presence, 'touch_vault') as touch, \
                 patch.object(presence.select, 'select', return_value=([keyboard], [], [])), \
                 patch.object(cardputerfido.os, 'read', side_effect=[
                     BlockingIOError(), hid_packet(7, 0x91)]), \
                 patch.object(cardputerfido, 'show_ready') as ready, \
                 patch.object(cardputerfido, 'send') as send:
                body = bytes([command]) + cbor2.dumps(request, canonical=True)
                cardputerfido.process(42, 7, 0x90, body, handler)
                self.assertEqual(send.call_args_list, [
                    call(42, 7, 0xbb, b'\x02'), call(42, 7, 0x90, b'\x2d')])
                keyboard.ungrab.assert_called_once()
                keyboard.close.assert_called_once()
                ready.assert_called_once_with(1)
                result.assert_not_called()
                touch.assert_not_called()
                save.assert_not_called()
                entry['private_key'].sign.assert_not_called()
                self.assertEqual(entry['counter'], 2)
                self.assertIsNone(credentials.assertion_state)

    def test_cancel_after_full_batch_on_nonblocking_transport(self):
        def wait_for_presence(payload, poll, handler):
            self.assertFalse(poll())
            poll()
            self.fail('Queued CANCEL was missed')

        host, device = socket.socketpair(type=socket.SOCK_DGRAM)
        with host, device, patch.object(cardputerfido, 'show_ready'), \
             patch.object(cardputerfido, 'channels', {7, 8}), \
             patch.object(cardputerfido, 'make_credential', side_effect=wait_for_presence):
            device.setblocking(False)
            host.settimeout(1)
            for _ in range(cardputerfido.PRESENCE_BATCH_SIZE):
                host.send(hid_packet(8, 0x91))
            host.send(hid_packet(7, 0x91))
            fd = device.fileno()
            cardputerfido.receive_packet(fd, hid_packet(7, 0x90, b'\x01'), None)
            self.assertEqual(host.recv(64), hid_packet(7, 0xbb, b'\x02'))
            self.assertEqual(host.recv(64), hid_packet(7, 0x90, b'\x2d'))
            cardputerfido.receive_packet(fd, hid_packet(7, 0x81, b'ping'), None)
            self.assertEqual(host.recv(64), hid_packet(7, 0x81, b'ping'))

    def test_busy_channel_and_cancel_scope_during_presence(self):
        reports = [hid_packet(8, 0x91), hid_packet(9, 0x91),
                   hid_packet(7, 0x91, b'x'), hid_packet(8, 0x81),
                   hid_packet(8, 0x86, b'n' * 8), hid_packet(9, 0x81),
                   hid_packet(7, 0), BlockingIOError()]
        with patch.object(cardputerfido, 'channels', {7, 8}), \
             patch.object(cardputerfido.os, 'read', side_effect=reports), \
             patch.object(cardputerfido, 'send') as send:
            cardputerfido.presence_callback(42, 7, cbor=True)()
            self.assertEqual(send.call_args_list, [
                call(42, 8, 0xbf, b'\x06'), call(42, 8, 0xbf, b'\x06'),
                call(42, 9, 0xbf, b'\x0b'), call(42, 7, 0xbb, b'\x02')])

    def test_u2f_ignores_cancel_and_init_resynchronizes_without_stale_reply(self):
        nonce = b'n' * 8
        reports = [hid_packet(7, 0x91), BlockingIOError(), hid_packet(7, 0x86, nonce)]

        def wait_for_presence(payload, poll, handler):
            poll()
            poll()
            self.fail('INIT did not interrupt the request')

        with patch.object(cardputerfido, 'channels', {7}), \
             patch.object(cardputerfido.os, 'read', side_effect=reports), \
             patch.object(cardputerfido, 'process_apdu', side_effect=wait_for_presence), \
             patch.object(cardputerfido, 'show_ready'), \
             patch.object(cardputerfido, 'send') as send:
            cardputerfido.process(42, 7, 0x83, b'', None)
            send.assert_called_once_with(42, 7, 0x86, nonce + struct.pack('>I', 7)
                                         + bytes([2, 0, 2, 0, 4]))
            cardputerfido.receive_packet(42, hid_packet(7, 0x81, b'ping'), None)
            send.assert_called_with(42, 7, 0x81, b'ping')

    def test_hid_fragmentation_sequence_and_busy_channel(self):
        cid = 0x1234
        other = 0x5678
        payload = bytes(range(100))
        initial = (struct.pack('>IBH', cid, 0x81, len(payload)) + payload[:57]).ljust(64, b'\0')
        continuation = (struct.pack('>IB', cid, 0) + payload[57:]).ljust(64, b'\0')
        with patch.object(cardputerfido, 'channels', {cid, other}), \
             patch.object(cardputerfido, 'pending', {}), \
             patch.object(cardputerfido, 'send') as send, \
             patch.object(cardputerfido, 'process') as process:
            for source in (cid, other, 0):
                cardputerfido.receive_packet(42, hid_packet(source, 0x91), None)
            cardputerfido.receive_packet(42, initial, None)
            for source in (cid, other, 0):
                cardputerfido.receive_packet(42, hid_packet(source, 0x91), None)
            send.assert_not_called()
            process.assert_not_called()
            busy = struct.pack('>IBH', other, 0x81, 0).ljust(64, b'\0')
            cardputerfido.receive_packet(42, busy, None)
            send.assert_called_with(42, other, 0xbf, b'\x06')
            cardputerfido.receive_packet(42, continuation, None)
            process.assert_called_once_with(42, cid, 0x81, payload, None)
            cardputerfido.receive_packet(42, initial, None)
            invalid = (struct.pack('>IB', cid, 1) + payload[57:]).ljust(64, b'\0')
            cardputerfido.receive_packet(42, invalid, None)
            send.assert_called_with(42, cid, 0xbf, b'\x04')
            self.assertFalse(cardputerfido.pending)

    def test_synthetic_encrypted_legacy_vaults_and_validation(self):
        key = ec.generate_private_key(ec.SECP256R1())
        encoded = key.private_bytes(serialization.Encoding.DER,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        cid = b'z' * 32
        entry = {'private_key': encoded, 'rp': 'example.test',
                 'user': {'id': b'user'}, 'counter': 0}
        password = 'synthetic test password'
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(vault, 'VAULT', Path(directory) / 'vault.bin'), \
             patch.dict(credentials.credentials, {}, clear=True), \
             patch.object(credentials, 'pin_state', None), \
             patch.object(credentials.credential_vault, 'key', None), \
             patch.object(credentials.credential_vault, 'salt', None), \
             patch.object(credentials, 'PinState'):
            writer = vault.Vault()
            writer.salt = b's' * 16
            writer.key = writer.derive_key(password)
            for version in (None, 2, 3, 4):
                fixture = {cid: entry} if version is None else {
                    'format': version, 'credentials': {cid: entry}, 'pin': default_pin_state()}
                writer.save(fixture)
                before = vault.VAULT.read_bytes()
                credentials.load_credentials(password_reader=lambda _: password)
                self.assertEqual(vault.VAULT.read_bytes(), before)
                self.assertIn(cid, credentials.credentials)
            for changes in ({'counter': -1}, {'counter': True}, {'rp': ''},
                            {'user': {'id': b''}}, {'protocol': 'u2f'}):
                writer.save({cid: dict(entry, **changes)})
                before = vault.VAULT.read_bytes()
                with self.assertRaises(ValueError):
                    credentials.load_credentials(password_reader=lambda _: password)
                self.assertEqual(vault.VAULT.read_bytes(), before)
                self.assertFalse(credentials.credentials)

    def test_presence_error_does_not_log_exception_content(self):
        output = io.StringIO()
        with patch.object(presence, 'find_keyboard', side_effect=ValueError('private.example')), \
             redirect_stdout(output):
            self.assertFalse(presence.confirm_presence())
        self.assertIn('ValueError', output.getvalue())
        self.assertNotIn('private.example', output.getvalue())

    def test_usb_recovery_preserves_state_on_failure(self):
        path = Path(__file__).resolve().parents[1] / 'app' / 'recover-usb.py'
        spec = importlib.util.spec_from_file_location('recover_usb_test', path)
        recovery = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(recovery)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gadgets = root / 'gadgets'
            gadgets.mkdir()
            original = gadgets / 'cp0hid'
            fido = gadgets / 'cardputerfido'
            state = root / 'state'
            original.mkdir()
            (original / 'UDC').write_text(recovery.UDC)
            with patch.multiple(recovery, BASE=gadgets, ORIGINAL=original, FIDO=fido, STATE=state):
                recovery.prepare()
                with self.assertRaises(RuntimeError):
                    recovery.prepare()
                fido.mkdir()
                with patch.object(recovery.subprocess, 'run', side_effect=RuntimeError('stop failed')):
                    with self.assertRaises(RuntimeError):
                        recovery.recover()
                self.assertEqual(state.read_text(), recovery.UDC)
                fido.rmdir()
                (original / 'UDC').write_text('')
                recovery.recover()
                self.assertEqual((original / 'UDC').read_text().strip(), recovery.UDC)
                self.assertFalse(state.exists())
                fido.mkdir()
                with self.assertRaises(RuntimeError):
                    recovery.recover()

    def test_explicit_and_discoverable_assertion_presence(self):
        cid = b'x' * 32
        key = ec.generate_private_key(ec.SECP256R1())
        entry = {'private_key': key, 'rp': 'example.test',
                 'user': {'id': b'user'}, 'counter': 0,
                 'resident': True, 'protocol': 'fido2'}
        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False, is_set=False))
        request = {1: 'example.test', 2: b'h' * 32,
                   3: [{'id': cid, 'type': 'public-key'}]}
        with patch.dict(credentials.credentials, {cid: entry}, clear=True), \
             patch.object(credentials, 'save_credentials'), \
             patch.object(credentials, 'confirm_presence', return_value=True) as confirm:
            silent = dict(request, **{})
            silent[5] = {'up': False}
            response = credentials.get_assertion(cbor2.dumps(silent), None, handler)
            self.assertEqual(response[0], 0)
            self.assertEqual(cbor2.loads(response[1:])[2][32] & 1, 0)
            confirm.assert_not_called()
            response = credentials.get_assertion(cbor2.dumps(request), None, handler)
            self.assertEqual(response[0], 0)
            self.assertEqual(cbor2.loads(response[1:])[2][32] & 1, 1)
            confirm.assert_called_once()
            missing = dict(request, **{})
            missing[3] = [{'id': b'missing', 'type': 'public-key'}]
            confirm.reset_mock()
            self.assertEqual(credentials.get_assertion(cbor2.dumps(missing), None, handler), b'\x2e')
            confirm.assert_called_once()
            confirm.return_value = False
            self.assertEqual(credentials.get_assertion(cbor2.dumps(missing), None, handler), b'\x27')
            discoverable = {1: 'example.test', 2: b'h' * 32, 5: {'up': False}}
            with patch.object(credentials, 'verify_user', return_value=(0, True)):
                self.assertEqual(credentials.get_assertion(cbor2.dumps(discoverable), None, handler), b'\x2b')

    def test_vault_accepts_legacy_p256_and_rejects_other_keys(self):
        def encoded(key):
            return key.private_bytes(serialization.Encoding.DER,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())

        entry = {'private_key': encoded(ec.generate_private_key(ec.SECP256R1())),
                 'rp': 'example.test', 'user': {'id': b'user'}, 'counter': 0}
        cid = b'x' * 32
        pin = default_pin_state()
        versions = [{cid: entry}] + [
            {'format': version, 'credentials': {cid: entry}, 'pin': pin}
            for version in (2, 3, 4)
        ]
        with patch.dict(credentials.credentials, {}, clear=True), \
             patch.object(credentials, 'pin_state', None), \
             patch.object(credentials.credential_vault, 'key', None), \
             patch.object(credentials.credential_vault, 'salt', None), \
             patch.object(credentials, 'PinState'), \
             patch.object(credentials.credential_vault, 'unlock') as unlock:
            for fixture in versions:
                unlock.return_value = fixture
                credentials.load_credentials()
                self.assertIsInstance(credentials.credentials[cid]['private_key'].curve,
                                      ec.SECP256R1)
            for key in (ec.generate_private_key(ec.SECP384R1()),
                        rsa.generate_private_key(public_exponent=65537, key_size=2048)):
                unlock.return_value = {cid: dict(entry, private_key=encoded(key))}
                with self.assertRaises(ValueError):
                    credentials.load_credentials()
                self.assertFalse(credentials.credentials)
                self.assertIsNone(credentials.credential_vault.key)

    def test_direct_start_respects_maintenance_after_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            lock = state / 'lock'
            fake_stat = SimpleNamespace(st_mode=0o100600, st_uid=0)
            with patch.object(application, 'INSTANCE_LOCK', str(lock)), \
                 patch.object(application, 'MAINTENANCE_STATE', str(state)), \
                 patch.object(application.os, 'fstat', return_value=fake_stat), \
                 patch.object(application, 'main') as main, \
                 patch.object(application.signal, 'signal'):
                for marker in ('pending.json', 'blocked'):
                    path = state / marker
                    path.symlink_to(state / 'missing')
                    self.assertEqual(application.run_single_instance(), 1)
                    main.assert_not_called()
                    path.unlink()
                self.assertEqual(application.run_single_instance(), 0)
                main.assert_called_once()
                fake_stat.st_mode = 0o100666
                self.assertEqual(application.run_single_instance(), 1)
                main.assert_called_once()

    def test_hid_reports_are_complete_and_bounded(self):
        reports = []
        with patch.object(cardputerfido.select, 'select', return_value=([], [42], [])), \
             patch.object(cardputerfido.os, 'write', side_effect=lambda fd, data: reports.append(data) or len(data)):
            cardputerfido.send(42, 1, 0x90, bytes(range(100)))
        self.assertEqual([len(report) for report in reports], [64, 64])
        self.assertEqual(reports[0][7:], bytes(range(57)))
        self.assertEqual(reports[1][5:48], bytes(range(57, 100)))
        with patch.object(cardputerfido.select, 'select', return_value=([], [], [])):
            with self.assertRaises(TimeoutError):
                cardputerfido.send(42, 1, 0x90, b'')
        with patch.object(cardputerfido.select, 'select', return_value=([], [42], [])), \
             patch.object(cardputerfido.os, 'write', return_value=2):
            with self.assertRaises(OSError):
                cardputerfido.send(42, 1, 0x90, b'')

    def test_u2f_display_and_authentication(self):
        application = bytes(range(32))
        challenge = bytes(range(32, 64))
        handler = SimpleNamespace(pin_state=SimpleNamespace(storage_failed=False))
        observed = []

        def presence(_keepalive, **kwargs):
            lines = display.request_id_lines(kwargs['operation'], kwargs['rp_id'])
            observed.append(lines)
            return lines is not None

        with patch.dict(credentials.credentials, {}, clear=True), \
             patch.object(credentials, 'save_credentials'), \
             patch.object(u2f, 'confirm_presence', side_effect=presence):
            response = u2f.register(challenge + application, lambda: None, handler)
            self.assertEqual(response[-2:], u2f.SW_OK)
            handle = response[67:99]
            self.assertEqual(response[66], 32)
            data = challenge + application + bytes([len(handle)]) + handle
            self.assertEqual(u2f.authenticate(data, u2f.CHECK_ONLY, None, handler), u2f.SW_CONDITIONS)
            result = u2f.authenticate(data, u2f.ENFORCE_PRESENCE, None, handler)
            self.assertEqual(result[-2:], u2f.SW_OK)
            self.assertEqual(result[:5], b'\x01\x00\x00\x00\x01')
            credentials.credentials[handle]['private_key'].public_key().verify(
                result[5:-2], application + result[:5] + challenge, ec.ECDSA(hashes.SHA256()))
        self.assertEqual(observed, [[application.hex()[:32], application.hex()[32:]]] * 2)
        for invalid in ('U2F: ' + application.hex()[:16], 'A' * 64, '0' * 63):
            self.assertIsNone(display.request_id_lines('U2F Registration', invalid))

    def test_initialization_failure_cleans_resources(self):
        keyboard = Mock()
        handler = Mock()
        for failing in ('open', 'navigation', 'display'):
            with self.subTest(failing=failing):
                keyboard.reset_mock()
                handler.reset_mock()
                with patch.object(cardputerfido, 'get_pin_state'), \
                     patch.object(cardputerfido, 'ClientPinHandler', return_value=handler), \
                     patch.object(cardputerfido, 'find_keyboard', return_value=keyboard), \
                     patch.object(cardputerfido.os, 'open', side_effect=OSError() if failing == 'open' else None, return_value=42), \
                     patch.object(cardputerfido.os, 'close') as close, \
                     patch.object(cardputerfido, 'Navigation', side_effect=RuntimeError() if failing == 'navigation' else None), \
                     patch.object(cardputerfido, 'show_ready', side_effect=RuntimeError() if failing == 'display' else None):
                    with self.assertRaises((OSError, RuntimeError)):
                        cardputerfido.run_fido('/synthetic')
                keyboard.close.assert_called_once()
                handler.invalidate_token.assert_called_once()
                if failing == 'open':
                    close.assert_not_called()
                else:
                    close.assert_called_once_with(42)


if __name__ == '__main__':
    unittest.main()
