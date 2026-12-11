"""
Variable-Length Quantity (VLQ) encoding for S7CommPlus.

S7CommPlus uses VLQ encoding for integer values in the protocol framing.
This is similar to MIDI VLQ or protobuf varints, with some S7-specific
variations for signed values and 64-bit special handling.

Encoding scheme:
    - Each byte uses 7 data bits + 1 continuation bit (MSB)
    - continuation bit = 1 means more bytes follow
    - continuation bit = 0 means this is the last byte
    - Big-endian byte order (most significant group first)
    - Signed values use bit 6 of the first byte as a sign flag

64-bit special case:
    - 8 bytes of 7-bit groups = 56 bits, which is less than 64
    - The 9th byte uses all 8 bits (no continuation flag)
    - This avoids needing a 10th byte

Reference: thomas-v2/S7CommPlusDriver/Core/S7p.cs

Every request passes through these functions, so the lengths nearly all values
take (up to four bytes, and five for 32-bit values) are written out one by one
instead of looping over the 7-bit groups; only longer 64-bit values loop.
"""

# Every 1-byte encoding (values 0x00-0x7F), the most common length, built
# once at import. CPython shares one object per single byte, so it holds no copies.
_ALL_BYTES = bytes(range(0x80))
# Slices, unlike bytes((i,)), return CPython's shared one-byte objects.
_ONE_BYTE = tuple(_ALL_BYTES[i : i + 1] for i in range(0x80))


def _continued(value: int, count: int) -> bytes:
    """Return the low ``count`` 7-bit groups of ``value``, most significant first, each with the continuation bit."""
    out = bytearray(count)
    for i in range(count - 1, -1, -1):
        out[i] = (value & 0x7F) | 0x80
        value >>= 7
    return bytes(out)


def encode_uint32_vlq(value: int) -> bytes:
    """Encode an unsigned 32-bit integer as VLQ.

    Args:
        value: Unsigned integer (0 to 2^32-1)

    Returns:
        VLQ-encoded bytes (1-5 bytes)
    """
    # The 1-4 byte branches repeat encode_uint64_vlq's; change both together.
    if value < 0x80:
        if value < 0:
            raise ValueError(f"Value out of range for uint32 VLQ: {value}")
        return _ONE_BYTE[value]
    if value < 0x4000:
        return bytes((((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value < 0x200000:
        return bytes((((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value < 0x10000000:
        return bytes((((value >> 21) & 0x7F) | 0x80, ((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value > 0xFFFFFFFF:
        raise ValueError(f"Value out of range for uint32 VLQ: {value}")
    return bytes(
        (
            ((value >> 28) & 0x7F) | 0x80,
            ((value >> 21) & 0x7F) | 0x80,
            ((value >> 14) & 0x7F) | 0x80,
            ((value >> 7) & 0x7F) | 0x80,
            value & 0x7F,
        )
    )


def decode_uint32_vlq(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a VLQ-encoded unsigned 32-bit integer.

    Args:
        data: Buffer containing VLQ data
        offset: Starting position in buffer

    Returns:
        Tuple of (decoded_value, bytes_consumed)
    """
    # The first four bytes are read as in decode_uint64_vlq; change both together.
    try:
        b = data[offset]
        if b < 0x80:
            return b, 1
        value = b & 0x7F
        b = data[offset + 1]
        if b < 0x80:
            return (value << 7) | b, 2
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 2]
        if b < 0x80:
            return (value << 7) | b, 3
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 3]
        if b < 0x80:
            return (value << 7) | b, 4
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 4]
    except IndexError:
        if offset < -len(data):
            raise
        raise ValueError("Unexpected end of VLQ data") from None
    if b >= 0x80:
        raise ValueError("Unterminated uint32 VLQ: the fifth byte has a continuation flag")
    value = (value << 7) | b
    # Five 7-bit groups hold 35 bits, more than the type.
    if value > 0xFFFFFFFF:
        raise ValueError(f"Value out of range for uint32 VLQ: {value}")
    return value, 5


def encode_int32_vlq(value: int) -> bytes:
    """Encode a signed 32-bit integer as VLQ.

    Signed VLQ uses bit 6 of the first byte as a sign indicator.
    Negative values are encoded in a compact two's-complement-like form.
    The encoding is the shortest one, as the PLC sends: -64 is ``40``, not
    ``ff 40``.

    Args:
        value: Signed integer (-2^31 to 2^31-1)

    Returns:
        VLQ-encoded bytes (1-5 bytes)
    """
    # The 1-4 byte branches repeat encode_int64_vlq's; change both together.
    # Each lower bound is inclusive: -64 * 128**k, the most negative value of each length, needs no extra byte.
    if -0x40 <= value < 0x40:
        return _ONE_BYTE[value & 0x7F]
    if -0x2000 <= value < 0x2000:
        return bytes((((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if -0x100000 <= value < 0x100000:
        return bytes((((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if -0x8000000 <= value < 0x8000000:
        return bytes((((value >> 21) & 0x7F) | 0x80, ((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value < -0x80000000 or value > 0x7FFFFFFF:
        raise ValueError(f"Value out of range for int32 VLQ: {value}")
    return bytes(
        (
            ((value >> 28) & 0x7F) | 0x80,
            ((value >> 21) & 0x7F) | 0x80,
            ((value >> 14) & 0x7F) | 0x80,
            ((value >> 7) & 0x7F) | 0x80,
            value & 0x7F,
        )
    )


def decode_int32_vlq(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a VLQ-encoded signed 32-bit integer.

    Args:
        data: Buffer containing VLQ data
        offset: Starting position in buffer

    Returns:
        Tuple of (decoded_value, bytes_consumed)
    """
    # The first four bytes are read as in decode_int64_vlq; change both together.
    try:
        b = data[offset]
        # The first 7-bit group is two's complement: bit 6 is the sign.
        if b < 0x80:
            return (b ^ 0x40) - 0x40, 1
        value = ((b & 0x7F) ^ 0x40) - 0x40
        b = data[offset + 1]
        if b < 0x80:
            return (value << 7) | b, 2
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 2]
        if b < 0x80:
            return (value << 7) | b, 3
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 3]
        if b < 0x80:
            return (value << 7) | b, 4
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 4]
    except IndexError:
        if offset < -len(data):
            raise
        raise ValueError("Unexpected end of VLQ data") from None
    if b >= 0x80:
        raise ValueError("Unterminated int32 VLQ: the fifth byte has a continuation flag")
    value = (value << 7) | b
    # Five 7-bit groups hold 35 bits, more than the type.
    if value < -0x80000000 or value > 0x7FFFFFFF:
        raise ValueError(f"Value out of range for int32 VLQ: {value}")
    return value, 5


def encode_uint64_vlq(value: int) -> bytes:
    """Encode an unsigned 64-bit integer as VLQ.

    64-bit VLQ has special handling: since 8 groups of 7 bits = 56 bits < 64,
    the 9th byte uses all 8 bits (no continuation flag).

    Args:
        value: Unsigned integer (0 to 2^64-1); must be a Python ``int``, not an int-like type such as a numpy integer

    Returns:
        VLQ-encoded bytes (1-9 bytes)
    """
    # The 1-4 byte branches repeat encode_uint32_vlq's; change both together.
    if value < 0x80:
        if value < 0:
            raise ValueError(f"Value out of range for uint64 VLQ: {value}")
        return _ONE_BYTE[value]
    if value < 0x4000:
        return bytes((((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value < 0x200000:
        return bytes((((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value < 0x10000000:
        return bytes((((value >> 21) & 0x7F) | 0x80, ((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if value <= 0x00FFFFFFFFFFFFFF:
        return _continued(value >> 7, (value.bit_length() - 1) // 7) + _ONE_BYTE[value & 0x7F]
    if value > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"Value out of range for uint64 VLQ: {value}")
    return _continued(value >> 8, 8) + bytes((value & 0xFF,))


def decode_uint64_vlq(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a VLQ-encoded unsigned 64-bit integer.

    Args:
        data: Buffer containing VLQ data
        offset: Starting position in buffer

    Returns:
        Tuple of (decoded_value, bytes_consumed)
    """
    # The first four bytes are read as in decode_uint32_vlq; change both together.
    try:
        b = data[offset]
        if b < 0x80:
            return b, 1
        value = b & 0x7F
        b = data[offset + 1]
        if b < 0x80:
            return (value << 7) | b, 2
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 2]
        if b < 0x80:
            return (value << 7) | b, 3
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 3]
        if b < 0x80:
            return (value << 7) | b, 4
        value = (value << 7) | (b & 0x7F)
        for length in range(5, 9):
            b = data[offset + length - 1]
            value = (value << 7) | (b & 0x7F)
            if b < 0x80:
                return value, length
        # 9th byte: all 8 bits are data (special 64-bit handling)
        return (value << 8) | data[offset + 8], 9
    except IndexError:
        if offset < -len(data):
            raise
        raise ValueError("Unexpected end of VLQ data") from None


def encode_int64_vlq(value: int) -> bytes:
    """Encode a signed 64-bit integer as VLQ.

    Args:
        value: Signed integer (-2^63 to 2^63-1); must be a Python ``int``, not an int-like type such as a numpy integer

    Returns:
        VLQ-encoded bytes (1-9 bytes)
    """
    # The 1-4 byte branches repeat encode_int32_vlq's; change both together.
    # Each lower bound is inclusive: -64 * 128**k, the most negative value of each length, needs no extra byte.
    if -0x40 <= value < 0x40:
        return _ONE_BYTE[value & 0x7F]
    if -0x2000 <= value < 0x2000:
        return bytes((((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if -0x100000 <= value < 0x100000:
        return bytes((((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if -0x8000000 <= value < 0x8000000:
        return bytes((((value >> 21) & 0x7F) | 0x80, ((value >> 14) & 0x7F) | 0x80, ((value >> 7) & 0x7F) | 0x80, value & 0x7F))
    if -0x80000000000000 <= value < 0x80000000000000:
        # ~value is the magnitude that sets a negative value's length, as in the bounds above.
        return _continued(value >> 7, (value if value >= 0 else ~value).bit_length() // 7) + _ONE_BYTE[value & 0x7F]
    if value < -0x8000000000000000 or value > 0x7FFFFFFFFFFFFFFF:
        raise ValueError(f"Value out of range for int64 VLQ: {value}")
    return _continued(value >> 8, 8) + bytes((value & 0xFF,))


def decode_int64_vlq(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a VLQ-encoded signed 64-bit integer.

    Args:
        data: Buffer containing VLQ data
        offset: Starting position in buffer

    Returns:
        Tuple of (decoded_value, bytes_consumed)
    """
    # The first four bytes are read as in decode_int32_vlq; change both together.
    try:
        b = data[offset]
        # The first 7-bit group is two's complement: bit 6 is the sign.
        if b < 0x80:
            return (b ^ 0x40) - 0x40, 1
        value = ((b & 0x7F) ^ 0x40) - 0x40
        b = data[offset + 1]
        if b < 0x80:
            return (value << 7) | b, 2
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 2]
        if b < 0x80:
            return (value << 7) | b, 3
        value = (value << 7) | (b & 0x7F)
        b = data[offset + 3]
        if b < 0x80:
            return (value << 7) | b, 4
        value = (value << 7) | (b & 0x7F)
        for length in range(5, 9):
            b = data[offset + length - 1]
            value = (value << 7) | (b & 0x7F)
            if b < 0x80:
                return value, length
        # 9th byte: all 8 bits are data
        return (value << 8) | data[offset + 8], 9
    except IndexError:
        if offset < -len(data):
            raise
        raise ValueError("Unexpected end of VLQ data") from None
