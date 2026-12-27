import cbor2

MAX_SIZE = 1024
MAX_DEPTH = 8


class InvalidCBOR(ValueError):
    pass


class CBORValidator:

    def __init__(self, data):
        if not isinstance(data, bytes):
            raise InvalidCBOR("Invalid input type")

        if not data or len(data) > MAX_SIZE:
            raise InvalidCBOR("Invalid message size")

        self.data = data
        self.pos = 0

    def take(self, length):
        end = self.pos + length

        if end > len(self.data):
            raise InvalidCBOR("Truncated message")

        value = self.data[self.pos:end]
        self.pos = end

        return value

    def read_length(self, additional):

        if additional < 24:
            return additional

        sizes = {
            24: 1,
            25: 2,
            26: 4,
            27: 8
        }

        if additional not in sizes:
            raise InvalidCBOR("Invalid or indefinite length")

        value = int.from_bytes(
            self.take(sizes[additional]),
            "big"
        )

        minimum = {
            24: 24,
            25: 256,
            26: 65536,
            27: 4294967296
        }

        if value < minimum[additional]:
            raise InvalidCBOR("Non-minimal CBOR encoding")

        return value

    def parse(self, depth=0):

        if depth > MAX_DEPTH:
            raise InvalidCBOR("Maximum depth exceeded")

        initial = self.take(1)[0]

        major = initial >> 5
        additional = initial & 31

        if major == 6:
            raise InvalidCBOR("CBOR tags not supported")

        if major == 7:

            if additional in (20, 21, 22):
                return

            raise InvalidCBOR("Unsupported simple value")

        length = self.read_length(additional)

        # Positive and negative integers
        if major in (0, 1):
            return

        # Byte and text strings
        if major in (2, 3):
            self.take(length)
            return

        # Arrays
        if major == 4:

            if length > MAX_SIZE:
                raise InvalidCBOR("Array too large")

            for _ in range(length):
                self.parse(depth + 1)

            return

        # Maps
        if major == 5:

            if length > MAX_SIZE:
                raise InvalidCBOR("Map too large")

            keys = set()

            for _ in range(length):

                start = self.pos

                self.parse(depth + 1)

                encoded_key = self.data[start:self.pos]

                key = cbor2.loads(encoded_key)

                if type(key) not in (int, str, bytes):
                    raise InvalidCBOR("Unsupported map key")

                if key in keys:
                    raise InvalidCBOR("Duplicate map key")

                keys.add(key)

                self.parse(depth + 1)

            return

        raise InvalidCBOR("Unsupported CBOR type")

    def validate(self):
        self.parse()

        if self.pos != len(self.data):
            raise InvalidCBOR("Trailing data")


def safe_loads(data):

    try:
        validator = CBORValidator(data)
        validator.validate()

        result = cbor2.loads(data)

    except InvalidCBOR:
        raise

    except Exception as e:
        raise InvalidCBOR("Invalid CBOR message") from e

    if not isinstance(result, dict):
        raise InvalidCBOR("Expected CBOR map")

    return result
