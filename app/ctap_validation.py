SUCCESS = 0x00
INVALID_PARAMETER = 0x02
CBOR_UNEXPECTED_TYPE = 0x11
MISSING_PARAMETER = 0x14
INVALID_OPTION = 0x2C


def validate_descriptors(items):
    if not isinstance(items, list):
        return CBOR_UNEXPECTED_TYPE

    for item in items:
        if not isinstance(item, dict):
            return CBOR_UNEXPECTED_TYPE

        if "id" not in item or "type" not in item:
            return MISSING_PARAMETER

        if not isinstance(item["id"], bytes):
            return CBOR_UNEXPECTED_TYPE

        if not isinstance(item["type"], str):
            return CBOR_UNEXPECTED_TYPE

        if not item["id"]:
            return INVALID_PARAMETER

        if item["type"] != "public-key":
            return INVALID_PARAMETER

    return SUCCESS


def validate_extensions(extensions):
    if not isinstance(extensions, dict):
        return CBOR_UNEXPECTED_TYPE

    for key in extensions:
        if not isinstance(key, str):
            return CBOR_UNEXPECTED_TYPE

    return SUCCESS


def validate_options(options):
    if not isinstance(options, dict):
        return CBOR_UNEXPECTED_TYPE

    for key, value in options.items():
        if not isinstance(key, str):
            return CBOR_UNEXPECTED_TYPE

        if type(value) is not bool:
            return CBOR_UNEXPECTED_TYPE

    return SUCCESS


def validate_make_credential(request):

    if not all(k in request for k in (1, 2, 3, 4)):
        return MISSING_PARAMETER

    client_hash = request[1]
    rp = request[2]
    user = request[3]
    algorithms = request[4]

    if not isinstance(client_hash, bytes):
        return CBOR_UNEXPECTED_TYPE

    if len(client_hash) != 32:
        return INVALID_PARAMETER

    if not isinstance(rp, dict):
        return CBOR_UNEXPECTED_TYPE

    if not isinstance(user, dict):
        return CBOR_UNEXPECTED_TYPE

    if "id" not in rp or "id" not in user:
        return MISSING_PARAMETER

    if not isinstance(rp["id"], str):
        return CBOR_UNEXPECTED_TYPE

    if not rp["id"]:
        return INVALID_PARAMETER

    if not isinstance(user["id"], bytes):
        return CBOR_UNEXPECTED_TYPE

    if not 1 <= len(user["id"]) <= 64:
        return INVALID_PARAMETER

    for entity in (rp, user):
        for key in ("name", "displayName"):
            if key in entity:
                if not isinstance(entity[key], str):
                    return CBOR_UNEXPECTED_TYPE

    if not isinstance(algorithms, list):
        return CBOR_UNEXPECTED_TYPE

    if not algorithms:
        return INVALID_PARAMETER

    for algorithm in algorithms:

        if not isinstance(algorithm, dict):
            return CBOR_UNEXPECTED_TYPE

        if "alg" not in algorithm or "type" not in algorithm:
            return MISSING_PARAMETER

        if type(algorithm["alg"]) is not int:
            return CBOR_UNEXPECTED_TYPE

        if not isinstance(algorithm["type"], str):
            return CBOR_UNEXPECTED_TYPE

    status = validate_descriptors(
        request.get(5, [])
    )

    if status != SUCCESS:
        return status

    status = validate_extensions(
        request.get(6, {})
    )

    if status != SUCCESS:
        return status

    options = request.get(7, {})
    status = validate_options(options)
    if status != SUCCESS:
        return status
    return INVALID_OPTION if "up" in options else SUCCESS


def validate_get_assertion(request):

    if not all(k in request for k in (1, 2)):
        return MISSING_PARAMETER

    rp_id = request[1]
    client_hash = request[2]

    if not isinstance(rp_id, str):
        return CBOR_UNEXPECTED_TYPE

    if not rp_id:
        return INVALID_PARAMETER

    if not isinstance(client_hash, bytes):
        return CBOR_UNEXPECTED_TYPE

    if len(client_hash) != 32:
        return INVALID_PARAMETER

    status = validate_descriptors(
        request.get(3, [])
    )

    if status != SUCCESS:
        return status

    status = validate_extensions(
        request.get(4, {})
    )

    if status != SUCCESS:
        return status

    options = request.get(5, {})
    status = validate_options(options)
    if status != SUCCESS:
        return status
    return INVALID_OPTION if "rk" in options else SUCCESS
