from uuid import UUID

FORMAT_VERSION = 4


def default_pin_state():
    return {
        "pin_hash": None,
        "retries": 8,
        "consecutive_failures": 0,
        "boot_id": None
    }


def validate_pin_state(state):
    if not isinstance(state, dict):
        raise ValueError("Invalid PIN state")

    state = dict(state)
    state.setdefault("boot_id", None)

    required = {
        "pin_hash",
        "retries",
        "consecutive_failures",
        "boot_id"
    }

    if set(state) != required:
        raise ValueError("Campos PIN invalidos")

    pin_hash = state["pin_hash"]
    retries = state["retries"]
    failures = state["consecutive_failures"]

    if pin_hash is not None:
        if not isinstance(pin_hash, bytes):
            raise ValueError("Invalid PIN hash")

        if len(pin_hash) != 16:
            raise ValueError("Invalid PIN hash length")

    if type(retries) is not int or not 0 <= retries <= 8:
        raise ValueError("Invalid PIN retry counter")

    if type(failures) is not int or not 0 <= failures <= 3:
        raise ValueError("Invalid temporary failure counter")

    if pin_hash is None:
        if retries != 8 or failures != 0:
            raise ValueError("Estado PIN inconsistente")

    boot_id = state["boot_id"]

    if boot_id is not None:
        if not isinstance(boot_id, str):
            raise ValueError("Invalid boot ID")

        if str(UUID(boot_id)) != boot_id:
            raise ValueError("Invalid boot ID")

    return dict(state)


def decode_vault(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid vault format")

    if all(isinstance(cid, bytes) for cid in data):
        return data, default_pin_state()

    if type(data.get("format")) is not int:
        raise ValueError("Invalid vault version")

    if data.get("format") not in (2, 3, FORMAT_VERSION):
        raise ValueError("Unknown vault version")

    if set(data) != {"format", "credentials", "pin"}:
        raise ValueError("Invalid vault fields")

    credentials = data["credentials"]

    if not isinstance(credentials, dict):
        raise ValueError("Invalid credentials")

    if not all(isinstance(cid, bytes) for cid in credentials):
        raise ValueError("Invalid identifier")

    pin = validate_pin_state(data["pin"])

    return credentials, pin


def encode_vault(credentials, pin):
    if not isinstance(credentials, dict):
        raise ValueError("Invalid credentials")

    if not all(isinstance(cid, bytes) for cid in credentials):
        raise ValueError("Invalid identifier")

    return {
        "format": FORMAT_VERSION,
        "credentials": credentials,
        "pin": validate_pin_state(pin)
    }
