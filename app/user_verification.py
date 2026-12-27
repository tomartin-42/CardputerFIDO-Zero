SUCCESS = 0x00
INVALID_PARAMETER = 0x02
CBOR_UNEXPECTED_TYPE = 0x11
MISSING_PARAMETER = 0x14
OPERATION_DENIED = 0x27
UNSUPPORTED_OPTION = 0x2B
PIN_INVALID = 0x31
PIN_AUTH_INVALID = 0x33
PIN_NOT_SET = 0x35
PIN_REQUIRED = 0x36
OTHER = 0x7F


def verify_user(
    request,
    client_hash,
    options,
    handler,
    operation,
    confirm=None
):
    if operation == "make":
        auth_key = 8
        protocol_key = 9
    elif operation == "get":
        auth_key = 6
        protocol_key = 7
    else:
        raise ValueError("Invalid operation")

    if not isinstance(client_hash, bytes):
        return INVALID_PARAMETER, False

    if len(client_hash) != 32:
        return INVALID_PARAMETER, False

    if not isinstance(options, dict):
        return CBOR_UNEXPECTED_TYPE, False

    if handler.pin_state.storage_failed:
        handler.invalidate_token()
        return OTHER, False

    if auth_key not in request:

        if protocol_key in request:
            return MISSING_PARAMETER, False

        if operation == "make" and handler.pin_state.is_set:
            return PIN_REQUIRED, False

        if options.get("uv"):
            return UNSUPPORTED_OPTION, False

        return SUCCESS, False

    pin_auth = request[auth_key]

    if not isinstance(pin_auth, bytes):
        return CBOR_UNEXPECTED_TYPE, False

    # Authenticator selection request
    if len(pin_auth) == 0:
        if confirm is None or not confirm():
            return OPERATION_DENIED, False

        if handler.pin_state.is_set:
            return PIN_INVALID, False

        return PIN_NOT_SET, False

    if protocol_key not in request:
        return MISSING_PARAMETER, False

    protocol = request[protocol_key]

    if type(protocol) is not int:
        return CBOR_UNEXPECTED_TYPE, False

    if protocol != 1:
        return INVALID_PARAMETER, False

    if len(pin_auth) != 16:
        return PIN_AUTH_INVALID, False

    status = handler.pin_state.status()

    if status != SUCCESS:
        handler.invalidate_token()
        return status, False

    if not handler.verify_pin_auth(
        client_hash,
        pin_auth,
        protocol
    ):
        return PIN_AUTH_INVALID, False

    return SUCCESS, True
