import os
import tempfile
import secrets
import cbor2

from pathlib import Path
from getpass import getpass

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT = Path(__file__).resolve().parent / "credentials.enc"
MAGIC = b"CPFIDO05"

class Vault:

    def __init__(self):
        self.key = None
        self.salt = None

    def derive_key(self, password):
        kdf = Scrypt(
            salt=self.salt,
            length=32,
            n=2**15,
            r=8,
            p=1
        )

        return kdf.derive(password.encode("utf-8"))

    def unlock(self, password_reader=getpass):
        if VAULT.exists():
            raw = VAULT.read_bytes()

            if len(raw) < 52 or raw[:8] != MAGIC:
                raise ValueError("Invalid vault")

            self.salt = raw[8:24]

            password = password_reader("Master Password")
            if password is None:
                raise InterruptedError("Desbloqueo cancelado")

            self.key = self.derive_key(password)

            nonce = raw[24:36]
            ciphertext = raw[36:]

            plaintext = AESGCM(self.key).decrypt(
                nonce,
                ciphertext,
                raw[:24]
            )

            return cbor2.loads(plaintext)

        print("Creating new encrypted vault")

        password = password_reader("New Master Password")
        confirm = password_reader("Confirm Password")

        if password is None or confirm is None:
            raise InterruptedError("Creacion cancelada")

        if password != confirm:
            raise ValueError("Passwords do not match")

        if len(password) < 12:
            raise ValueError("Minimum 12 characters")

        self.salt = secrets.token_bytes(16)
        self.key = self.derive_key(password)

        self.save({})
        return {}

    def save(self, data):
        if self.key is None:
            raise RuntimeError("Vault locked")

        nonce = secrets.token_bytes(12)
        header = MAGIC + self.salt

        plaintext = cbor2.dumps(data, canonical=True)

        ciphertext = AESGCM(self.key).encrypt(
            nonce,
            plaintext,
            header
        )

        fd, tmp = tempfile.mkstemp(
            prefix=".vault-",
            dir=VAULT.parent
        )

        try:
            with os.fdopen(fd, "wb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(header + nonce + ciphertext)
                f.flush()
                os.fsync(f.fileno())

            os.replace(tmp, VAULT)

            dirfd = os.open(VAULT.parent, os.O_DIRECTORY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)

        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


    def change_password(self, password_reader=getpass):
        from cryptography.exceptions import InvalidTag

        if not VAULT.exists():
            raise ValueError("Vault does not exist")

        # Verify the current password.
        current = Vault()
        data = current.unlock(
            password_reader=password_reader
        )

        new_password = password_reader(
            "New Password"
        )

        if new_password is None:
            raise InterruptedError("Cambio cancelado")

        confirm = password_reader(
            "Confirm Password"
        )

        if confirm is None:
            raise InterruptedError("Cambio cancelado")

        if new_password != confirm:
            raise ValueError(
                "Passwords do not match"
            )

        if len(new_password) < 12:
            raise ValueError(
                "Minimum 12 characters"
            )

        # Derive a new encryption key.
        replacement = Vault()
        replacement.salt = secrets.token_bytes(16)
        replacement.key = replacement.derive_key(
            new_password
        )

        # Verify the encrypted data before saving.
        test_nonce = secrets.token_bytes(12)
        plaintext = cbor2.dumps(data, canonical=True)

        encrypted = AESGCM(replacement.key).encrypt(
            test_nonce,
            plaintext,
            None
        )

        recovered = AESGCM(replacement.key).decrypt(
            test_nonce,
            encrypted,
            None
        )

        if recovered != plaintext:
            raise RuntimeError("Error de cifrado")

        # Save the new vault atomically.
        replacement.save(data)

        self.key = replacement.key
        self.salt = replacement.salt

        current.key = None
        replacement.key = None

        print("Master password updated", flush=True)
