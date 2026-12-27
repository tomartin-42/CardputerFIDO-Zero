import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import (
    Cipher, algorithms, modes
)


PIN_PROTOCOL = 1
PIN_AUTH_LENGTH = 16
PIN_TOKEN_LENGTH = 32


class PinProtocolV1:

    def __init__(self):
        self.regenerate_key()

    def regenerate_key(self):
        self._private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

    def get_public_key(self):
        public = self._private_key.public_key()
        numbers = public.public_numbers()

        return {
            1: 2,
            3: -25,
            -1: 1,
            -2: numbers.x.to_bytes(32, "big"),
            -3: numbers.y.to_bytes(32, "big")
        }

    def derive_shared_secret(self, peer):
        if not isinstance(peer, dict):
            raise ValueError("Invalid COSE key")

        if (
            any(type(peer.get(k)) is not int for k in (1, 3, -1))
            or peer.get(1) != 2
            or peer.get(3) != -25
            or peer.get(-1) != 1
        ):
            raise ValueError("Invalid COSE parameters")

        x = peer.get(-2)
        y = peer.get(-3)

        if (
            not isinstance(x, bytes)
            or not isinstance(y, bytes)
            or len(x) != 32
            or len(y) != 32
        ):
            raise ValueError("Invalid EC coordinates")

        public = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1()
        ).public_key()

        shared = self._private_key.exchange(
            ec.ECDH(), public
        )

        return hashlib.sha256(shared).digest()

    @staticmethod
    def encrypt(key, data):
        if len(key) != 32:
            raise ValueError("Invalid AES key")

        if not data or len(data) % 16:
            raise ValueError("Invalid plaintext length")

        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(bytes(16))
        )

        enc = cipher.encryptor()
        return enc.update(data) + enc.finalize()

    @staticmethod
    def decrypt(key, data):
        if len(key) != 32:
            raise ValueError("Invalid AES key")

        if not data or len(data) % 16:
            raise ValueError("Invalid ciphertext length")

        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(bytes(16))
        )

        dec = cipher.decryptor()
        return dec.update(data) + dec.finalize()

    @staticmethod
    def authenticate(key, data):
        return hmac.new(
            key,
            data,
            hashlib.sha256
        ).digest()[:PIN_AUTH_LENGTH]

    @staticmethod
    def verify(key, data, signature):
        if not isinstance(signature, bytes):
            return False

        if len(signature) != PIN_AUTH_LENGTH:
            return False

        expected = PinProtocolV1.authenticate(
            key, data
        )

        return hmac.compare_digest(
            expected, signature
        )

    @staticmethod
    def generate_token():
        return secrets.token_bytes(
            PIN_TOKEN_LENGTH
        )
