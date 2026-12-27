from ctap_validation import (
    validate_make_credential,
    validate_get_assertion
)
from safe_cbor import safe_loads
from user_verification import verify_user
from presence import confirm_presence
import hashlib
import secrets
import struct
import cbor2
import select
import sys
import time

from cryptography.hazmat.primitives.asymmetric import ec

credentials = {}

assertion_state = None
ASSERTION_TIMEOUT = 30


def clear_assertions():
    global assertion_state
    assertion_state = None

def make_credential(payload, keepalive, pin_handler):

    if pin_handler.pin_state.storage_failed:
        pin_handler.invalidate_token()
        return bytes([0x7F])


    try:
        request = safe_loads(payload)

        status = validate_make_credential(request)

        if status != 0:
            return bytes([status])

        client_hash = request[1]
        rp_id = request[2]["id"]
        user = request[3]
        algorithms = request[4]
        options = request.get(7, {})

        if not isinstance(client_hash, bytes):
            return bytes([0x02])

        if len(client_hash) != 32:
            return bytes([0x02])

        if not isinstance(rp_id, str) or not rp_id:
            return bytes([0x02])

    except Exception:
        return bytes([0x12])

    if not any(
        a.get("alg") == -7 and a.get("type") == "public-key"
        for a in algorithms
    ):
        return bytes([0x26])

    resident = options.get("rk", False)

    status, uv = verify_user(
        request,
        client_hash,
        options,
        pin_handler,
        "make",
        confirm=lambda: confirm_presence(
            keepalive,
            operation="PIN Verification",
            rp_id=rp_id,
            user=str(user.get("name", ""))
        )
    )

    if status != 0:
        return bytes([status])

    if resident and not uv:
        return bytes([
            0x36 if pin_handler.pin_state.is_set else 0x35
        ])

    if not confirm_presence(
        keepalive,
        operation="Registration",
        rp_id=rp_id,
        user=str(user.get("name", ""))
    ):
        return bytes([0x27])

    if uv and not pin_handler.verify_pin_auth(client_hash, request[8], request[9]):
        return bytes([0x33])

    for item in request.get(5, []):
        existing = credentials.get(item.get("id"))

        if existing and existing["rp"] == rp_id:
            return bytes([0x19])

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_numbers()

    credential_id = secrets.token_bytes(32)

    while credential_id in credentials:
        credential_id = secrets.token_bytes(32)

    cose_key = {
        1: 2,
        3: -7,
        -1: 1,
        -2: public_key.x.to_bytes(32, "big"),
        -3: public_key.y.to_bytes(32, "big")
    }

    rp_hash = hashlib.sha256(rp_id.encode()).digest()

    auth_data = (
        rp_hash
        + bytes([0x45 if uv else 0x41])
        + struct.pack(">I", 0)
        + bytes(16)
        + struct.pack(">H", len(credential_id))
        + credential_id
        + cbor2.dumps(cose_key, canonical=True)
    )

    replaced = {}

    if resident:
        replaced = {
            cid: entry
            for cid, entry in credentials.items()
            if entry.get("resident", False)
            and entry.get("protocol", "fido2") == "fido2"
            and entry["rp"] == rp_id
            and entry["user"]["id"] == user["id"]
        }

        for cid in replaced:
            credentials.pop(cid)

    credentials[credential_id] = {
        "private_key": private_key,
        "rp": rp_id,
        "user": user,
        "counter": 0,
        "resident": resident,
        "protocol": "fido2"
    }

    response = {
        1: "none",
        2: auth_data,
        3: {}
    }

    try:
        save_credentials()
    except Exception:
        credentials.pop(credential_id, None)
        credentials.update(replaced)
        pin_handler.pin_state.storage_failed = True
        pin_handler.invalidate_token()
        print("Credential storage error", flush=True)
        return bytes([0x7F])

    print("MAKE_CREDENTIAL OK", flush=True)
    print("Credentials:", len(credentials), flush=True)

    return bytes([0]) + cbor2.dumps(response, canonical=True)


def get_assertion(
    payload, keepalive, pin_handler, channel=None
):
    global assertion_state
    clear_assertions()


    if pin_handler.pin_state.storage_failed:
        pin_handler.invalidate_token()
        return bytes([0x7F])

    from cryptography.hazmat.primitives import hashes

    try:
        request = safe_loads(payload)

        status = validate_get_assertion(request)

        if status != 0:
            return bytes([status])

        rp_id = request[1]
        client_hash = request[2]
        allow_list = request.get(3, [])
        options = request.get(5, {})

        if not isinstance(client_hash, bytes):
            return bytes([0x02])

        if len(client_hash) != 32:
            return bytes([0x02])

        if not isinstance(rp_id, str) or not rp_id:
            return bytes([0x02])

    except Exception:
        return bytes([0x12])

    status, uv = verify_user(
        request,
        client_hash,
        options,
        pin_handler,
        "get",
        confirm=lambda: confirm_presence(
            keepalive,
            operation="PIN Verification",
            rp_id=rp_id,
            user=""
        )
    )

    if status != 0:
        return bytes([status])

    discoverable = not allow_list

    if discoverable and not uv:
        return bytes([
            0x36 if pin_handler.pin_state.is_set else 0x35
        ])

    matches = []

    if discoverable:
        matches = [
            cid for cid, entry in credentials.items()
            if entry.get("resident", False)
            and entry.get("protocol", "fido2") == "fido2"
            and entry["rp"] == rp_id
        ]
    else:
        for item in allow_list:
            cid = item["id"]
            entry = credentials.get(cid)

            if (
                entry
                and entry.get("protocol", "fido2") == "fido2"
                and entry["rp"] == rp_id
                and cid not in matches
            ):
                matches.append(cid)

        # CTAP2 selects one credential from a non-empty allow list.
        matches = matches[:1]

    silent = options.get("up", True) is False

    # Keep discoverable accounts private during silent requests.
    if discoverable and silent:
        return bytes([0x2B])

    if not silent:
        if not matches:
            user_label = "Account"
        elif len(matches) == 1:
            user_label = str(
                credentials[matches[0]]["user"].get("name", "")
            )
        else:
            user_label = f"{len(matches)} accounts available"

        if not confirm_presence(
            keepalive,
            operation="Authentication",
            rp_id=rp_id,
            user=user_label
        ):
            return bytes([0x27])

    if uv and not pin_handler.verify_pin_auth(client_hash, request[6], request[7]):
        return bytes([0x33])

    if not matches:
        return bytes([0x2E])

    result = build_assertion(
        matches[0],
        client_hash,
        silent,
        uv,
        pin_handler,
        include_user=discoverable,
        number=len(matches)
    )

    if result[0] == 0 and len(matches) > 1:
        assertion_state = {
            "remaining": matches[1:],
            "client_hash": client_hash,
            "silent": silent,
            "uv": uv,
            "discoverable": discoverable,
            "channel": channel,
            "handler": pin_handler,
            "token": pin_handler.pin_token if uv else None,
            "expires": time.monotonic() + ASSERTION_TIMEOUT
        }

    return result


def get_next_assertion(pin_handler, channel=None):
    global assertion_state

    state = assertion_state

    if state is None:
        return bytes([0x30])

    if (
        state["channel"] != channel
        or state["handler"] is not pin_handler
        or time.monotonic() >= state["expires"]
        or pin_handler.pin_state.storage_failed
    ):
        clear_assertions()
        return bytes([0x30])

    if state["uv"]:
        if (
            pin_handler.pin_state.status() != 0
            or pin_handler.pin_token is None
            or pin_handler.pin_token != state["token"]
            or pin_handler.token_expires_at is None
            or time.monotonic() >= pin_handler.token_expires_at
        ):
            clear_assertions()
            return bytes([0x30])

    cid = state["remaining"].pop(0)

    result = build_assertion(
        cid,
        state["client_hash"],
        state["silent"],
        state["uv"],
        pin_handler,
        include_user=state["discoverable"]
    )

    if result[0] != 0 or not state["remaining"]:
        clear_assertions()
    else:
        state["expires"] = time.monotonic() + ASSERTION_TIMEOUT

    return result


def build_assertion(
    credential_id,
    client_hash,
    silent,
    uv,
    pin_handler,
    include_user=False,
    number=1
):
    from cryptography.hazmat.primitives import hashes

    if pin_handler.pin_state.storage_failed:
        pin_handler.invalidate_token()
        return bytes([0x7F])

    selected = credentials.get(credential_id)

    if selected is None:
        return bytes([0x2E])

    rp_id = selected["rp"]

    previous_counter = selected["counter"]

    if (
        type(previous_counter) is not int
        or not 0 <= previous_counter < 0xFFFFFFFF
    ):
        print("Invalid or exhausted signature counter", flush=True)
        return bytes([0x7F])

    selected["counter"] = previous_counter + 1

    rp_hash = hashlib.sha256(rp_id.encode()).digest()

    auth_data = (
        rp_hash
        + bytes([(0x00 if silent else 0x01) | (0x04 if uv else 0x00)])
        + struct.pack(">I", selected["counter"])
    )

    signature = selected["private_key"].sign(
        auth_data + client_hash,
        ec.ECDSA(hashes.SHA256())
    )

    response = {
        1: {
            "id": credential_id,
            "type": "public-key"
        },
        2: auth_data,
        3: signature
    }

    if include_user:
        response[4] = {
            "id": selected["user"]["id"]
        }

        if uv:
            for field in ("name", "displayName"):
                if field in selected["user"]:
                    response[4][field] = selected["user"][field]

    if number > 1:
        response[5] = number

    try:
        save_credentials()
    except Exception:
        selected["counter"] = previous_counter
        pin_handler.pin_state.storage_failed = True
        pin_handler.invalidate_token()
        print("Credential storage error", flush=True)
        return bytes([0x7F])

    print("GET_ASSERTION OK", flush=True)
    print("Counter:", selected["counter"], flush=True)

    return bytes([0]) + cbor2.dumps(response, canonical=True)


# Persistent storage (v0.5)

from vault import Vault
from vault_format import decode_vault, encode_vault
from pin_state import PinState

from cryptography.hazmat.primitives import serialization

credential_vault = Vault()
pin_state = None


def get_pin_state():
    if credential_vault.key is None or pin_state is None:
        raise RuntimeError("Vault locked")

    return pin_state


def persist_pin_state(state):
    save_credentials(pin_override=state)


def clear_pin_state():
    global pin_state
    clear_assertions()
    pin_state = None


def load_credentials(password_reader=None):
    global pin_state
    clear_assertions()

    credentials.clear()
    pin_state = None
    credential_vault.key = None
    credential_vault.salt = None

    try:
        return _load_credentials(password_reader)
    except BaseException:
        credentials.clear()
        pin_state = None
        credential_vault.key = None
        credential_vault.salt = None
        raise


def _load_credentials(password_reader=None):
    global pin_state

    pin_state = None
    if password_reader is None:
        stored = credential_vault.unlock()
    else:
        stored = credential_vault.unlock(
            password_reader=password_reader
        )
    stored, stored_pin = decode_vault(stored)

    recovered = {}

    for cid, entry in stored.items():
        if not cid or not isinstance(entry, dict):
            raise ValueError("Invalid credential entry")
        rp = entry.get("rp")
        user = entry.get("user")
        counter = entry.get("counter")
        if not isinstance(rp, str) or not rp:
            raise ValueError("Invalid credential RP")
        if (not isinstance(user, dict) or not isinstance(user.get("id"), bytes)
                or not 1 <= len(user["id"]) <= 64):
            raise ValueError("Invalid credential user")
        if any(field in user and not isinstance(user[field], str)
               for field in ("name", "displayName")):
            raise ValueError("Invalid credential user name")
        if type(counter) is not int or not 0 <= counter <= 0xffffffff:
            raise ValueError("Invalid credential counter")

        private_key = serialization.load_der_private_key(
            entry["private_key"],
            password=None
        )

        if (not isinstance(private_key, ec.EllipticCurvePrivateKey)
                or not isinstance(private_key.curve, ec.SECP256R1)):
            raise ValueError("Invalid credential private key")

        resident = entry.get("resident", False)

        if type(resident) is not bool:
            raise ValueError("Invalid credential type")

        protocol = entry.get("protocol", "fido2")

        if protocol not in ("fido2", "u2f"):
            raise ValueError("Invalid protocol")

        if protocol == "u2f" and resident:
            raise ValueError("Invalid resident U2F credential")
        if protocol == "u2f" and (len(rp) != 64 or any(c not in "0123456789abcdef" for c in rp)):
            raise ValueError("Invalid U2F application identifier")

        recovered[cid] = {
            "private_key": private_key,
            "rp": entry["rp"],
            "user": entry["user"],
            "counter": entry["counter"],
            "resident": entry.get("resident", False),
            "protocol": entry.get("protocol", "fido2")
        }

    credentials.clear()
    credentials.update(recovered)

    try:
        pin_state = PinState(
            stored_pin,
            persist_pin_state
        )
    except BaseException:
        credentials.clear()
        credential_vault.key = None
        credential_vault.salt = None
        pin_state = None
        raise

    print(
        "Credentials loaded:",
        len(credentials),
        flush=True
    )


def save_credentials(pin_override=None):
    try:
        if pin_state is not None and pin_state.storage_failed:
            raise RuntimeError("PIN storage unavailable")

        return _save_credentials(pin_override)

    except BaseException:
        if pin_state is not None:
            pin_state.storage_failed = True
        raise


def _save_credentials(pin_override=None):

    if pin_override is None:
        current_pin = get_pin_state()

        if current_pin.storage_failed:
            raise RuntimeError("PIN storage unavailable")

        pin_override = current_pin.state
    stored = {}

    for cid, entry in credentials.items():
        private_key = entry["private_key"].private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        stored[cid] = {
            "private_key": private_key,
            "rp": entry["rp"],
            "user": entry["user"],
            "counter": entry["counter"],
            "resident": entry.get("resident", False),
            "protocol": entry.get("protocol", "fido2")
        }

    credential_vault.save(
        encode_vault(stored, pin_override)
    )

    print("Encrypted vault updated", flush=True)
