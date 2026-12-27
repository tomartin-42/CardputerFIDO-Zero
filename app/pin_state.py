from pathlib import Path
from uuid import UUID
import hashlib
import hmac

from vault_format import validate_pin_state


PIN_INVALID = 0x31
PIN_BLOCKED = 0x32
PIN_AUTH_BLOCKED = 0x34
PIN_NOT_SET = 0x35
PIN_POLICY_VIOLATION = 0x37

SUCCESS = 0x00
MAX_RETRIES = 8
MAX_FAILURES = 3


class PinState:

    def __init__(self, state, persist, boot_id=None):
        self.state = validate_pin_state(state)
        self.persist = persist
        self.storage_failed = False

        if boot_id is None:
            boot_id = Path(
                "/proc/sys/kernel/random/boot_id"
            ).read_text().strip()

        self.boot_id = str(UUID(boot_id))

        previous = self.state["boot_id"]

        if previous != self.boot_id:
            updated = dict(self.state)

            if previous is not None:
                updated["consecutive_failures"] = 0

            updated["boot_id"] = self.boot_id
            self.commit(updated)

    def commit(self, state):
        if self.storage_failed:
            raise RuntimeError("PIN storage unavailable")

        validated = validate_pin_state(state)

        try:
            self.persist(dict(validated))
        except BaseException:
            self.storage_failed = True
            raise

        self.state = validated

    @property
    def retries(self):
        return self.state["retries"]

    @property
    def is_set(self):
        return self.state["pin_hash"] is not None

    def status(self):
        if self.storage_failed:
            raise RuntimeError("PIN storage unavailable")

        if not self.is_set:
            return PIN_NOT_SET

        if self.retries == 0:
            return PIN_BLOCKED

        if self.state["consecutive_failures"] >= MAX_FAILURES:
            return PIN_AUTH_BLOCKED

        return SUCCESS

    @staticmethod
    def hash_pin(pin):
        if not isinstance(pin, str):
            raise ValueError("Invalid PIN")

        encoded = pin.encode("utf-8")

        if (
            len(pin) < 4
            or len(encoded) > 63
            or b"\x00" in encoded
        ):
            raise ValueError("PIN does not meet policy")

        return hashlib.sha256(encoded).digest()[:16]

    def set_initial_pin(self, pin):
        if self.is_set:
            raise RuntimeError("PIN already set")

        self.commit({
            "pin_hash": self.hash_pin(pin),
            "retries": MAX_RETRIES,
            "consecutive_failures": 0,
            "boot_id": self.boot_id
        })

    def verify_hash(self, candidate):
        status = self.status()

        if status != SUCCESS:
            return status

        if not isinstance(candidate, bytes):
            raise ValueError("Invalid PIN hash")

        if len(candidate) != 16:
            raise ValueError("Invalid PIN hash length")

        # Persist the attempt before verification.
        updated = dict(self.state)
        updated["retries"] -= 1
        updated["consecutive_failures"] += 1

        self.commit(updated)

        if hmac.compare_digest(
            candidate,
            self.state["pin_hash"]
        ):
            updated = dict(self.state)
            updated["retries"] = MAX_RETRIES
            updated["consecutive_failures"] = 0

            self.commit(updated)
            return SUCCESS

        if self.retries == 0:
            return PIN_BLOCKED

        if self.state["consecutive_failures"] >= MAX_FAILURES:
            return PIN_AUTH_BLOCKED

        return PIN_INVALID
