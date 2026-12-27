from safe_cbor import safe_loads, InvalidCBOR
import time

import io
import cbor2

from client_pin import PinProtocolV1

SUCCESS = 0x00
INVALID_PARAMETER = 0x02
CBOR_UNEXPECTED_TYPE = 0x11
INVALID_CBOR = 0x12
MISSING_PARAMETER = 0x14
OTHER = 0x7F

GET_RETRIES = 0x01
GET_KEY_AGREEMENT = 0x02
SET_PIN = 0x03
CHANGE_PIN = 0x04
GET_PIN_TOKEN = 0x05
PIN_TOKEN_TTL = 300

PIN_AUTH_INVALID = 0x33
PIN_POLICY_VIOLATION = 0x37


class ClientPinHandler:

    def __init__(self, pin_state):
        self.pin_state = pin_state
        self.protocol = PinProtocolV1()
        self.pin_token = None
        self.token_expires_at = None

    @staticmethod
    def response(data=None):
        if data is None:
            return bytes([SUCCESS])

        return bytes([SUCCESS]) + cbor2.dumps(
            data,
            canonical=True
        )

    def set_pin(self, request):

        if self.pin_state.is_set:
            return bytes([PIN_AUTH_INVALID])

        if not all(k in request for k in (3, 4, 5)):
            return bytes([MISSING_PARAMETER])

        peer = request[3]
        pin_auth = request[4]
        new_pin_enc = request[5]

        if not isinstance(peer, dict):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if not isinstance(pin_auth, bytes):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if not isinstance(new_pin_enc, bytes):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if len(pin_auth) != 16:
            return bytes([PIN_AUTH_INVALID])

        if len(new_pin_enc) != 64:
            return bytes([INVALID_PARAMETER])

        try:
            shared = self.protocol.derive_shared_secret(peer)
        except ValueError:
            return bytes([INVALID_PARAMETER])

        if not self.protocol.verify(
            shared, new_pin_enc, pin_auth
        ):
            return bytes([PIN_AUTH_INVALID])

        padded = self.protocol.decrypt(
            shared, new_pin_enc
        )

        raw, separator, padding = padded.partition(bytes([0]))

        if not separator or any(padding):
            return bytes([PIN_POLICY_VIOLATION])

        try:
            pin = raw.decode("utf-8")
            self.pin_state.hash_pin(pin)
        except ValueError:
            return bytes([PIN_POLICY_VIOLATION])

        try:
            self.pin_state.set_initial_pin(pin)
        except Exception:
            return bytes([OTHER])

        return self.response()

    def change_pin(self, request):

        if not all(k in request for k in (3, 4, 5, 6)):
            return bytes([MISSING_PARAMETER])

        status = self.pin_state.status()

        if status != SUCCESS:
            self.invalidate_token()
            return bytes([status])

        peer = request[3]
        pin_auth = request[4]
        new_pin_enc = request[5]
        pin_hash_enc = request[6]

        if not isinstance(peer, dict):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if not all(isinstance(v, bytes) for v in (
            pin_auth, new_pin_enc, pin_hash_enc
        )):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if len(pin_auth) != 16:
            return bytes([PIN_AUTH_INVALID])

        if len(new_pin_enc) != 64:
            return bytes([INVALID_PARAMETER])

        if len(pin_hash_enc) != 16:
            return bytes([INVALID_PARAMETER])

        try:
            shared = self.protocol.derive_shared_secret(peer)
        except ValueError:
            return bytes([INVALID_PARAMETER])

        if not self.protocol.verify(
            shared,
            new_pin_enc + pin_hash_enc,
            pin_auth
        ):
            return bytes([PIN_AUTH_INVALID])

        current_hash = self.protocol.decrypt(
            shared, pin_hash_enc
        )

        try:
            status = self.pin_state.verify_hash(current_hash)
        except Exception:
            self.invalidate_token()
            return bytes([OTHER])

        if status != SUCCESS:
            self.invalidate_token()
            self.protocol.regenerate_key()
            return bytes([status])

        padded = self.protocol.decrypt(shared, new_pin_enc)

        raw, separator, padding = padded.partition(bytes([0]))

        if not separator or any(padding):
            return bytes([PIN_POLICY_VIOLATION])

        try:
            new_pin = raw.decode("utf-8")
            new_hash = self.pin_state.hash_pin(new_pin)
        except ValueError:
            return bytes([PIN_POLICY_VIOLATION])

        updated = dict(self.pin_state.state)
        updated["pin_hash"] = new_hash
        updated["retries"] = 8
        updated["consecutive_failures"] = 0

        try:
            self.pin_state.commit(updated)
        except Exception:
            self.invalidate_token()
            return bytes([OTHER])

        self.invalidate_token()

        return self.response()

    def verify_pin_auth(
        self,
        client_data_hash,
        pin_auth,
        pin_protocol
    ):
        if self.pin_state.storage_failed:
            self.invalidate_token()
            return False

        if self.pin_state.status() != SUCCESS:
            self.invalidate_token()
            return False

        if type(pin_protocol) is not int:
            return False

        if pin_protocol != 1:
            return False

        if self.pin_token is None:
            return False

        if (
            self.token_expires_at is None
            or time.monotonic() >= self.token_expires_at
        ):
            self.invalidate_token()
            return False

        if not isinstance(client_data_hash, bytes):
            return False

        if len(client_data_hash) != 32:
            return False

        return self.protocol.verify(
            self.pin_token,
            client_data_hash,
            pin_auth
        )

    def invalidate_token(self):
        self.pin_token = None
        self.token_expires_at = None

    def get_pin_token(self, request):

        if not all(k in request for k in (3, 6)):
            return bytes([MISSING_PARAMETER])

        status = self.pin_state.status()

        if status != SUCCESS:
            self.invalidate_token()
            return bytes([status])

        peer = request[3]
        pin_hash_enc = request[6]

        if not isinstance(peer, dict):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if not isinstance(pin_hash_enc, bytes):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if len(pin_hash_enc) != 16:
            return bytes([INVALID_PARAMETER])

        try:
            shared = self.protocol.derive_shared_secret(peer)
        except ValueError:
            return bytes([INVALID_PARAMETER])

        candidate = self.protocol.decrypt(
            shared, pin_hash_enc
        )

        try:
            status = self.pin_state.verify_hash(candidate)
        except Exception:
            self.invalidate_token()
            return bytes([OTHER])

        if status != SUCCESS:
            self.invalidate_token()
            self.protocol.regenerate_key()
            return bytes([status])

        self.pin_token = self.protocol.generate_token()
        self.token_expires_at = (
            time.monotonic() + PIN_TOKEN_TTL
        )

        encrypted = self.protocol.encrypt(
            shared, self.pin_token
        )

        return self.response({
            2: encrypted
        })

    def handle(self, payload):
        try:
            request = safe_loads(payload)

        except InvalidCBOR:
            return bytes([INVALID_CBOR])

        if not isinstance(request, dict):
            return bytes([CBOR_UNEXPECTED_TYPE])

        if 1 not in request or 2 not in request:
            return bytes([MISSING_PARAMETER])

        protocol = request[1]
        subcommand = request[2]

        if type(protocol) is not int:
            return bytes([CBOR_UNEXPECTED_TYPE])

        if type(subcommand) is not int:
            return bytes([CBOR_UNEXPECTED_TYPE])

        if protocol != 1:
            return bytes([INVALID_PARAMETER])

        if self.pin_state.storage_failed:
            self.invalidate_token()
            return bytes([OTHER])

        if subcommand == GET_RETRIES:
            return self.response({
                3: self.pin_state.retries
            })

        if subcommand == GET_KEY_AGREEMENT:
            return self.response({
                1: self.protocol.get_public_key()
            })

        if subcommand == SET_PIN:
            return self.set_pin(request)

        if subcommand == CHANGE_PIN:
            return self.change_pin(request)

        if subcommand == GET_PIN_TOKEN:
            return self.get_pin_token(request)

        return bytes([INVALID_PARAMETER])
