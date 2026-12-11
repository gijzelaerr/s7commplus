"""Tests for S7CommPlus VLQ (Variable-Length Quantity) encoding."""

from collections.abc import Callable

import pytest

from s7commplus.vlq import (
    encode_uint32_vlq,
    decode_uint32_vlq,
    encode_int32_vlq,
    decode_int32_vlq,
    encode_uint64_vlq,
    decode_uint64_vlq,
    encode_int64_vlq,
    decode_int64_vlq,
)


class TestUInt32Vlq:
    """Test unsigned 32-bit VLQ encoding/decoding."""

    @pytest.mark.parametrize(
        "value, expected_bytes",
        [
            (0, bytes([0x00])),
            (1, bytes([0x01])),
            (0x7F, bytes([0x7F])),
            (0x80, bytes([0x81, 0x00])),
            (0xFF, bytes([0x81, 0x7F])),
            (0x100, bytes([0x82, 0x00])),
            (0x3FFF, bytes([0xFF, 0x7F])),
            (0x4000, bytes([0x81, 0x80, 0x00])),
        ],
    )
    def test_encode_known_values(self, value: int, expected_bytes: bytes) -> None:
        assert encode_uint32_vlq(value) == expected_bytes

    @pytest.mark.parametrize(
        "value",
        [0, 1, 127, 128, 255, 256, 16383, 16384, 0xFFFF, 0xFFFFFF, 0xFFFFFFFF],
    )
    def test_roundtrip(self, value: int) -> None:
        encoded = encode_uint32_vlq(value)
        decoded, consumed = decode_uint32_vlq(encoded)
        assert decoded == value
        assert consumed == len(encoded)

    def test_decode_with_offset(self) -> None:
        prefix = bytes([0xAA, 0xBB])
        encoded = encode_uint32_vlq(12345)
        data = prefix + encoded
        decoded, consumed = decode_uint32_vlq(data, offset=2)
        assert decoded == 12345

    def test_encode_out_of_range(self) -> None:
        with pytest.raises(ValueError):
            encode_uint32_vlq(-1)
        with pytest.raises(ValueError):
            encode_uint32_vlq(0x100000000)

    def test_decode_truncated(self) -> None:
        # Continuation bit set but no more data
        with pytest.raises(ValueError):
            decode_uint32_vlq(bytes([0x80]))


class TestInt32Vlq:
    """Test signed 32-bit VLQ encoding/decoding."""

    @pytest.mark.parametrize(
        "value",
        [0, 1, -1, 63, -64, 64, -65, 127, -128, 0x7FFFFFFF, -0x80000000, 1234567, -1234567],
    )
    def test_roundtrip(self, value: int) -> None:
        encoded = encode_int32_vlq(value)
        decoded, consumed = decode_int32_vlq(encoded)
        assert decoded == value
        assert consumed == len(encoded)

    def test_negative_one(self) -> None:
        """Test that -1 encodes compactly."""
        encoded = encode_int32_vlq(-1)
        decoded, _ = decode_int32_vlq(encoded)
        assert decoded == -1

    def test_min_value(self) -> None:
        """Test INT32_MIN boundary."""
        encoded = encode_int32_vlq(-0x80000000)
        decoded, _ = decode_int32_vlq(encoded)
        assert decoded == -0x80000000

    def test_encode_out_of_range(self) -> None:
        with pytest.raises(ValueError):
            encode_int32_vlq(-0x80000001)
        with pytest.raises(ValueError):
            encode_int32_vlq(0x80000000)


class TestUInt64Vlq:
    """Test unsigned 64-bit VLQ encoding/decoding."""

    @pytest.mark.parametrize(
        "value",
        [
            0,
            1,
            127,
            128,
            0xFFFF,
            0xFFFFFFFF,
            0xFFFFFFFFFF,
            0x00FFFFFFFFFFFFFF,  # Just below the special threshold
            0x00FFFFFFFFFFFFFF + 1,  # At the special threshold
            0xFFFFFFFFFFFFFFFF,  # Max uint64
        ],
    )
    def test_roundtrip(self, value: int) -> None:
        encoded = encode_uint64_vlq(value)
        decoded, consumed = decode_uint64_vlq(encoded)
        assert decoded == value
        assert consumed == len(encoded)

    def test_max_encoding_length(self) -> None:
        """Max uint64 should encode in at most 9 bytes."""
        encoded = encode_uint64_vlq(0xFFFFFFFFFFFFFFFF)
        assert len(encoded) <= 9

    def test_encode_out_of_range(self) -> None:
        with pytest.raises(ValueError):
            encode_uint64_vlq(-1)
        with pytest.raises(ValueError):
            encode_uint64_vlq(0x10000000000000000)


class TestInt64Vlq:
    """Test signed 64-bit VLQ encoding/decoding."""

    @pytest.mark.parametrize(
        "value",
        [
            0,
            1,
            -1,
            63,
            -64,
            127,
            -128,
            0x7FFFFFFFFFFFFFFF,  # Max int64
            -0x8000000000000000,  # Min int64
            123456789012345,
            -123456789012345,
        ],
    )
    def test_roundtrip(self, value: int) -> None:
        encoded = encode_int64_vlq(value)
        decoded, consumed = decode_int64_vlq(encoded)
        assert decoded == value
        assert consumed == len(encoded)

    def test_max_encoding_length(self) -> None:
        """Max/min int64 should encode in at most 9 bytes."""
        assert len(encode_int64_vlq(0x7FFFFFFFFFFFFFFF)) <= 9
        assert len(encode_int64_vlq(-0x8000000000000000)) <= 9


class TestVlqRangeChecks:
    """A 5-byte VLQ holds 35 bits, and its last byte must end the value (#146)."""

    @pytest.mark.parametrize(
        "decode, data",
        [
            (decode_uint32_vlq, "ffffffff7f"),  # 2**35 - 1
            (decode_uint32_vlq, "9080808000"),  # 2**32
            (decode_uint32_vlq, "8080808080"),  # continuation flag on the fifth byte
            (decode_int32_vlq, "8fffffff7f"),  # 2**32 - 1
            (decode_int32_vlq, "8880808000"),  # 2**31
            (decode_int32_vlq, "f780808000"),  # -(2**31) - 1
            (decode_int32_vlq, "8080808080"),  # continuation flag on the fifth byte
        ],
    )
    def test_rejected(self, decode: Callable[[bytes], tuple[int, int]], data: str) -> None:
        with pytest.raises(ValueError, match="VLQ"):
            decode(bytes.fromhex(data))

    @pytest.mark.parametrize(
        "decode, encode, value",
        [
            (decode_uint32_vlq, encode_uint32_vlq, 0xFFFFFFFF),
            (decode_int32_vlq, encode_int32_vlq, 0x7FFFFFFF),
            (decode_int32_vlq, encode_int32_vlq, -0x80000000),
        ],
    )
    def test_limits_still_round_trip(
        self, decode: Callable[[bytes], tuple[int, int]], encode: Callable[[int], bytes], value: int
    ) -> None:
        encoded = encode(value)
        assert decode(encoded) == (value, len(encoded))

    def test_overlong_encoding_stays_accepted(self) -> None:
        assert decode_uint32_vlq(bytes.fromhex("8000")) == (0, 2)


@pytest.mark.parametrize(
    "encode, decode, value, wire",
    [
        # Bytes produced by the loop-based implementation before the unrolled rewrite.
        (encode_uint32_vlq, decode_uint32_vlq, 0x10000000, "8180808000"),
        (encode_uint32_vlq, decode_uint32_vlq, 0xFFFFFFFF, "8fffffff7f"),
        (encode_int32_vlq, decode_int32_vlq, 0x3F, "3f"),
        (encode_int32_vlq, decode_int32_vlq, 0x40, "8040"),
        (encode_int32_vlq, decode_int32_vlq, 0x2000, "80c000"),
        (encode_int32_vlq, decode_int32_vlq, 0x100000, "80c08000"),
        (encode_int32_vlq, decode_int32_vlq, 0x8000000, "80c0808000"),
        (encode_int32_vlq, decode_int32_vlq, -0x80000000, "f880808000"),
        (encode_int32_vlq, decode_int32_vlq, 0x7FFFFFFF, "87ffffff7f"),
        (encode_uint64_vlq, decode_uint64_vlq, 0x10000000, "8180808000"),
        (encode_uint64_vlq, decode_uint64_vlq, 0x80000000000000, "c080808080808000"),
        (encode_uint64_vlq, decode_uint64_vlq, 0xFFFFFFFFFFFFFF, "ffffffffffffff7f"),
        (encode_uint64_vlq, decode_uint64_vlq, 0x100000000000000, "80c080808080808000"),
        (encode_uint64_vlq, decode_uint64_vlq, 0xFFFFFFFFFFFFFFFF, "ffffffffffffffffff"),
        (encode_int64_vlq, decode_int64_vlq, 0x8000000, "80c0808000"),
        (encode_int64_vlq, decode_int64_vlq, 0x7FFFFFFFFFFFFF, "bfffffffffffff7f"),
        (encode_int64_vlq, decode_int64_vlq, 0x80000000000000, "80a080808080808000"),
        (encode_int64_vlq, decode_int64_vlq, -0x8000000000000000, "c08080808080808000"),
        (encode_int64_vlq, decode_int64_vlq, 0x7FFFFFFFFFFFFFFF, "bfffffffffffffffff"),
    ],
)
def test_length_edges_match_known_bytes(
    encode: Callable[[int], bytes], decode: Callable[[bytes], tuple[int, int]], value: int, wire: str
) -> None:
    assert encode(value) == bytes.fromhex(wire)
    assert decode(bytes.fromhex(wire)) == (value, len(wire) // 2)


@pytest.mark.parametrize(
    "encode, decode, value, short, long",
    [
        (encode_int32_vlq, decode_int32_vlq, -0x40, "40", "ff40"),
        (encode_int32_vlq, decode_int32_vlq, -0x2000, "c000", "ffc000"),
        (encode_int32_vlq, decode_int32_vlq, -0x100000, "c08000", "ffc08000"),
        (encode_int32_vlq, decode_int32_vlq, -0x8000000, "c0808000", "ffc0808000"),
        (encode_int64_vlq, decode_int64_vlq, -0x40, "40", "ff40"),
        (encode_int64_vlq, decode_int64_vlq, -0x2000, "c000", "ffc000"),
        (encode_int64_vlq, decode_int64_vlq, -0x100000, "c08000", "ffc08000"),
        (encode_int64_vlq, decode_int64_vlq, -0x8000000, "c0808000", "ffc0808000"),
        (encode_int64_vlq, decode_int64_vlq, -0x80000000000000, "c080808080808000", "ffe080808080808000"),
    ],
)
def test_signed_values_at_a_length_edge_have_two_forms(
    encode: Callable[[int], bytes], decode: Callable[[bytes], tuple[int, int]], value: int, short: str, long: str
) -> None:
    """At -2**(7k-1) a signed VLQ has a short form, which we send, and a long form one byte longer; both decode.

    Both forms were tested against an S7-1500 (FW V2.9): it accepts both on write, and its reads return the short
    form. The PLC test covered every DInt row here, and LInt only at -64 and -2**55.
    """
    assert encode(value) == bytes.fromhex(short)
    assert decode(bytes.fromhex(short)) == (value, len(short) // 2)
    assert decode(bytes.fromhex(short + "bb")) == (value, len(short) // 2)
    assert decode(bytes.fromhex(long)) == (value, len(long) // 2)


@pytest.mark.parametrize(
    "decode, wire",
    [
        (decode_uint32_vlq, "80808080"),
        (decode_int32_vlq, "80808080"),
        (decode_uint64_vlq, "80808080"),
        (decode_int64_vlq, "80808080"),
        (decode_uint64_vlq, "8080808080808080"),
        (decode_int64_vlq, "8080808080808080"),
    ],
)
def test_truncated_long_values_raise_value_error(decode: Callable[[bytes], tuple[int, int]], wire: str) -> None:
    with pytest.raises(ValueError, match="Unexpected end"):
        decode(bytes.fromhex(wire))


def _shortest_signed_length(value: int, max_groups: int) -> int:
    """The number of 7-bit groups a signed VLQ needs: k groups hold -64 * 128**(k - 1) .. 64 * 128**(k - 1) - 1."""
    for k in range(1, max_groups + 1):
        if -64 * 128 ** (k - 1) <= value < 64 * 128 ** (k - 1):
            return k
    return max_groups + 1


def _signed_boundaries(bits: int) -> list[int]:
    values = []
    for k in range(1, bits // 7 + 2):
        edge = 64 * 128 ** (k - 1)
        values += [edge - 1, edge, -edge, -edge - 1]
    low, high = -(2 ** (bits - 1)), 2 ** (bits - 1) - 1
    return sorted({v for v in values if low <= v <= high} | {low, high, 0, -1})


class TestSignedVlqIsShortest:
    """The PLC sends and accepts the shortest signed VLQ; s7commplus sends it too.

    Seen on a CPU 1512SP F-1 PN, FW V1.8.4: a DINT read back after writes of -64 and -8192 came as
    ``40`` and ``c0 00``, and the PLC accepted both those and the longer ``ff 40`` and ``ff c0 00``.
    """

    @pytest.mark.parametrize(
        "value, wire",
        [(63, "3f"), (-64, "40"), (-65, "ff3f"), (-8192, "c000"), (-8193, "ffbf7f")],
    )
    def test_int32_known_answers(self, value: int, wire: str) -> None:
        assert encode_int32_vlq(value).hex() == wire
        assert decode_int32_vlq(bytes.fromhex(wire)) == (value, len(wire) // 2)

    @pytest.mark.parametrize("value", _signed_boundaries(32))
    def test_int32_length(self, value: int) -> None:
        encoded = encode_int32_vlq(value)
        assert len(encoded) == _shortest_signed_length(value, 5)
        assert decode_int32_vlq(encoded) == (value, len(encoded))

    @pytest.mark.parametrize("value", _signed_boundaries(64))
    def test_int64_length(self, value: int) -> None:
        # Eight 7-bit groups hold -2**55 .. 2**55 - 1; anything wider takes the nine-byte form.
        encoded = encode_int64_vlq(value)
        assert len(encoded) == _shortest_signed_length(value, 8)
        assert decode_int64_vlq(encoded) == (value, len(encoded))

    def test_int64_most_negative_eight_byte_value(self) -> None:
        assert encode_int64_vlq(-(2**55)).hex() == "c080808080808000"
