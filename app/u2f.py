import secrets
import struct
import datetime

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import (
    hashes, serialization
)
from cryptography.hazmat.primitives.asymmetric import ec

import credentials as c
from presence import confirm_presence

SW_OK = bytes.fromhex("9000")
SW_WRONG_LENGTH = bytes.fromhex("6700")
SW_WRONG_DATA = bytes.fromhex("6a80")
SW_CONDITIONS = bytes.fromhex("6985")
SW_INS_NOT_SUPPORTED = bytes.fromhex("6d00")
SW_CLA_NOT_SUPPORTED = bytes.fromhex("6e00")
SW_WRONG_P1P2 = bytes.fromhex("6a86")
SW_INTERNAL_ERROR = bytes.fromhex("6f00")

REGISTER = 0x01
AUTHENTICATE = 0x02
VERSION = 0x03

ENFORCE_PRESENCE = 0x03
CHECK_ONLY = 0x07


def make_attestation():
    key = ec.generate_private_key(ec.SECP256R1())

    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "CardputerFIDO Experimental U2F"
        )
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        .sign(key, hashes.SHA256())
    )

    return key, cert.public_bytes(
        serialization.Encoding.DER
    )


def parse_apdu(message):
    if len(message) < 4:
        raise ValueError("Truncated APDU")

    cla, ins, p1, p2 = message[:4]
    tail = message[4:]

    if len(tail) <= 1:
        return cla, ins, p1, p2, b""

    if tail[0] == 0:
        if len(tail) == 3:
            return cla, ins, p1, p2, b""

        if len(tail) < 3:
            raise ValueError("Invalid extended APDU")

        length = int.from_bytes(tail[1:3], "big")
        start = 3
        allowed_extra = (0, 2)

    else:
        length = tail[0]
        start = 1
        allowed_extra = (0, 1)

    end = start + length

    if len(tail) - end not in allowed_extra:
        raise ValueError("Invalid APDU length")

    return cla, ins, p1, p2, tail[start:end]


def app_label(application):
    return application.hex()


def register(data, keepalive, handler):

    if len(data) != 64:
        return SW_WRONG_LENGTH

    challenge = data[:32]
    application = data[32:]

    if not confirm_presence(
        keepalive,
        operation="U2F Registration",
        rp_id=app_label(application),
        user="Unknown application"
    ):
        return SW_CONDITIONS

    private_key = ec.generate_private_key(ec.SECP256R1())

    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint
    )

    handle = secrets.token_bytes(32)

    while handle in c.credentials:
        handle = secrets.token_bytes(32)

    attestation_key, certificate = make_attestation()

    signed = (
        bytes([0])
        + application
        + challenge
        + handle
        + public_key
    )

    signature = attestation_key.sign(
        signed,
        ec.ECDSA(hashes.SHA256())
    )

    c.credentials[handle] = {
        "private_key": private_key,
        "rp": application.hex(),
        "user": {
            "id": handle,
            "name": "U2F"
        },
        "counter": 0,
        "resident": False,
        "protocol": "u2f"
    }

    try:
        c.save_credentials()

    except Exception:
        c.credentials.pop(handle, None)
        handler.pin_state.storage_failed = True
        handler.invalidate_token()
        return SW_INTERNAL_ERROR

    print("U2F REGISTER OK", flush=True)

    return (
        bytes([0x05])
        + public_key
        + bytes([len(handle)])
        + handle
        + certificate
        + signature
        + SW_OK
    )


def authenticate(data, control, keepalive, handler):

    if len(data) < 65:
        return SW_WRONG_LENGTH

    challenge = data[:32]
    application = data[32:64]
    handle_length = data[64]
    handle = data[65:]

    if not handle_length or len(handle) != handle_length:
        return SW_WRONG_LENGTH

    entry = c.credentials.get(handle)

    if (
        entry is None
        or entry.get("protocol") != "u2f"
        or entry["rp"] != application.hex()
    ):
        return SW_WRONG_DATA

    if control == CHECK_ONLY:
        return SW_CONDITIONS

    if control != ENFORCE_PRESENCE:
        return SW_WRONG_P1P2

    if not confirm_presence(
        keepalive,
        operation="U2F Authentication",
        rp_id=app_label(application),
        user="Unknown application"
    ):
        return SW_CONDITIONS

    previous = entry["counter"]

    if type(previous) is not int or not 0 <= previous < 0xffffffff:
        return SW_INTERNAL_ERROR

    counter = struct.pack(">I", previous + 1)
    presence = bytes([1])

    signature = entry["private_key"].sign(
        application + presence + counter + challenge,
        ec.ECDSA(hashes.SHA256())
    )

    entry["counter"] = previous + 1

    try:
        c.save_credentials()

    except Exception:
        entry["counter"] = previous
        handler.pin_state.storage_failed = True
        handler.invalidate_token()
        return SW_INTERNAL_ERROR

    print("U2F AUTHENTICATE OK", flush=True)

    return presence + counter + signature + SW_OK


def process_apdu(message, keepalive, handler):

    c.clear_assertions()

    try:
        cla, ins, p1, p2, data = parse_apdu(message)

    except ValueError:
        return SW_WRONG_LENGTH

    if cla != 0:
        return SW_CLA_NOT_SUPPORTED

    if p2 != 0:
        return SW_WRONG_P1P2

    if ins == VERSION:
        if p1 != 0:
            return SW_WRONG_P1P2
        if data:
            return SW_WRONG_LENGTH
        return b"U2F_V2" + SW_OK

    if handler.pin_state.storage_failed:
        handler.invalidate_token()
        return SW_INTERNAL_ERROR

    if ins == REGISTER:
        if p1 != 0:
            return SW_WRONG_P1P2
        return register(data, keepalive, handler)

    if ins == AUTHENTICATE:
        return authenticate(
            data, p1, keepalive, handler
        )

    return SW_INS_NOT_SUPPORTED
