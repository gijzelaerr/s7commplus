"""GetVarSubStreamed replies of a V1 SessionKey session start with the return value.

On both key families the controllers send the return value first and the
IntegrityId after the body, then four zero bytes (s7commplus-lean
docs/plans/implementation.md, "Captured on 2026-12-06", and the reply id rule
in "Reply IntegrityId values": the request's id plus the sequence number). The
client used to strip the leading value as an IntegrityId: a zero return value
then worked only when a zero byte followed it, and a short non-zero one was
dropped, so the error named the reply's IntegrityId instead.

Payloads, after the 10-byte response header:

- Captured, family 01: the CPU 1214C FW V4.2 protection-level reply of the
  s7commplus-lean fixture ``fixtures/s7-1200-v4.2-sessionkey-session.json``
  (``Tests.lean``, "response function 0x0586"); the CPU 1211C FW V4.5.2
  protection-level and challenge replies of Lean's keyed sessions of 2026-12-06
  (``Tests.lean``, ``testReplyIntegrityIds`` and the protection-level check).
- Captured, family 00: a CPU 1512SP F-1 PN FW V1.8 reply to a TIA Portal
  GetVarSubStreamed (an empty BLOB; s7-testlab
  ``private/mmtec/captures-20261130/CPU2_FW18_Online.pcapng``, sequence 5).
- Constructed: every non-zero return value. ``82 82 04`` is the short error
  code a CPU 1211C sent in a refused renewal reply (s7commplus-lean
  implementation.md, "Captured on 2026-12-06"); 0xAFF483000269FF9C is the
  ACCESS_DENIED a CPU 1211C FW V4.5.2 sent for a refused GetVarSubStreamed
  (``server.py``, ``_ACCESS_DENIED_RETURN_VALUE``). The layout around them is the
  captured one: return value, IntegrityId, four zero bytes.

The V3 envelopes are built here with a test key; only the payloads are captured.
"""

from __future__ import annotations

import asyncio
import struct
import time
from collections.abc import Generator
from typing import Any, Callable, Optional

import pytest

from s7commplus import server as server_module
from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.async_connection import S7CommPlusAsyncConnection
from s7commplus.client import S7CommPlusClient
from s7commplus.connection import (
    S7CommPlusConnection,
    _frame_request,
    _parse_get_var_substreamed_response,
    _parse_protection_level_response,
)
from s7commplus.error import S7ConnectionError, S7ReturnValueError
from s7commplus.protocol import FunctionCode, Ids, Opcode, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.v1_session_key.keys import KeyFamily
from s7commplus.vlq import encode_uint64_vlq

SESSION_KEY = bytes(range(24))
FAMILIES = [KeyFamily.S7_1500, KeyFamily.S7_1200]
FAMILY_IDS = ["family-00", "family-01"]
FILL = bytes(4)
_CHALLENGE_1211C = bytes.fromhex("2624ca79f831c10315161da129e382509eaafbaa")
_SHORT_ERROR = 0x8104  # encodes as 82 82 04
_ACCESS_DENIED = 0xAFF483000269FF9C


def _refusal(return_value: int, integrity_id: int = 5) -> bytes:
    """A refused GetVarSubStreamed reply laid out as the captured ones: return value, IntegrityId, fill."""
    return encode_uint64_vlq(return_value) + bytes([integrity_id]) + FILL


assert _refusal(_SHORT_ERROR).hex() == "82820405" + "00000000"

Parser = Callable[[bytes], Any]

# (label, family, payload, parser, expected value)
CAPTURED: list[tuple[str, KeyFamily, bytes, Parser, Any]] = [
    (
        "CPU 1214C FW V4.2 protection level 1, id 5",
        KeyFamily.S7_1200,
        bytes.fromhex("0000040105") + FILL,
        _parse_protection_level_response,
        1,
    ),
    (
        "CPU 1211C FW V4.5.2 protection level 3, id 3",
        KeyFamily.S7_1200,
        bytes.fromhex("000000040303") + FILL,
        _parse_protection_level_response,
        3,
    ),
    (
        "CPU 1211C FW V4.5.2 challenge, id 3",
        KeyFamily.S7_1200,
        bytes.fromhex("0000100214") + _CHALLENGE_1211C + b"\x03" + FILL,
        _parse_get_var_substreamed_response,
        _CHALLENGE_1211C,
    ),
    (
        "CPU 1512SP F-1 PN FW V1.8 empty BLOB, id 7",
        KeyFamily.S7_1500,
        bytes.fromhex("00000014000007") + FILL,
        _parse_get_var_substreamed_response,
        b"",
    ),
]

# (label, return value, parser); each runs on both families.
REFUSED: list[tuple[str, int, Parser]] = [
    ("protection level, short code", _SHORT_ERROR, _parse_protection_level_response),
    ("challenge, short code", _SHORT_ERROR, _parse_get_var_substreamed_response),
    ("protection level, ACCESS_DENIED", _ACCESS_DENIED, _parse_protection_level_response),
    ("challenge, ACCESS_DENIED", _ACCESS_DENIED, _parse_get_var_substreamed_response),
    ("protection level, 1", 1, _parse_protection_level_response),
]


def _setup(obj: Any, family: KeyFamily) -> None:
    obj._connected = True
    obj._session_id = 0x70000123
    obj._sequence_number = 4
    obj._protocol_version = ProtocolVersion.V1
    obj._session_key = SESSION_KEY
    obj._v1_session_key_family = family
    obj._with_integrity_id = True
    obj._integrity_id_read = 1
    obj._integrity_id_write = 0


def _reply_frame(sequence: int, payload: bytes) -> bytes:
    response = struct.pack(">BHHHHB", Opcode.RESPONSE, 0, FunctionCode.GET_VAR_SUBSTREAMED, 0, sequence, 0x34) + payload
    return _frame_request(response, ProtocolVersion.V3, SESSION_KEY)


def _sync_payload(family: KeyFamily, payload: bytes) -> bytes:
    """The payload the sync connection hands its parsers for a GetVarSubStreamed answered with ``payload``."""
    conn = S7CommPlusConnection("127.0.0.1")
    _setup(conn, family)
    conn._send_s7_data = lambda frame: None  # type: ignore[method-assign]
    conn._recv_response_frame = lambda sequence, timeout: _reply_frame(sequence, payload)  # type: ignore[method-assign]
    return conn._send_request(FunctionCode.GET_VAR_SUBSTREAMED, b"\x00" * 8, 4, False)


def _async_payload(family: KeyFamily, payload: bytes) -> bytes:
    """As `_sync_payload`, through the asyncio connection."""
    conn = S7CommPlusAsyncConnection()
    _setup(conn, family)
    conn._reader = object()  # type: ignore[assignment]
    conn._writer = object()  # type: ignore[assignment]

    async def send(frame: bytes) -> None:
        return None

    async def reply(sequence: Optional[int] = None) -> bytes:
        assert sequence is not None
        return _reply_frame(sequence, payload)

    conn._send_cotp_dt = send  # type: ignore[method-assign]
    conn._recv_response_frame = reply  # type: ignore[method-assign]
    return asyncio.run(conn._send_request_locked(FunctionCode.GET_VAR_SUBSTREAMED, b"\x00" * 8, 4, False))


SIDES = [pytest.param(_sync_payload, id="sync"), pytest.param(_async_payload, id="async")]


@pytest.mark.parametrize("decode", SIDES)
@pytest.mark.parametrize(("label", "family", "payload", "parse", "expected"), CAPTURED, ids=[c[0] for c in CAPTURED])
def test_captured_reply_is_read_return_value_first(
    decode: Callable[[KeyFamily, bytes], bytes], label: str, family: KeyFamily, payload: bytes, parse: Parser, expected: Any
) -> None:
    returned = decode(family, payload)
    assert returned == payload
    assert parse(returned) == expected


@pytest.mark.parametrize("decode", SIDES)
@pytest.mark.parametrize("family", FAMILIES, ids=FAMILY_IDS)
@pytest.mark.parametrize(("label", "return_value", "parse"), REFUSED, ids=[r[0] for r in REFUSED])
def test_refusal_reports_the_plc_return_value(
    decode: Callable[[KeyFamily, bytes], bytes], family: KeyFamily, label: str, return_value: int, parse: Parser
) -> None:
    returned = decode(family, _refusal(return_value))
    with pytest.raises(S7ConnectionError, match=f"return_value=0x{return_value:X}$"):
        parse(returned)


@pytest.mark.parametrize("decode", SIDES)
@pytest.mark.parametrize("family", FAMILIES, ids=FAMILY_IDS)
def test_refused_identification_read_names_the_return_value(
    decode: Callable[[KeyFamily, bytes], bytes], family: KeyFamily
) -> None:
    from s7commplus.identification import clock_from_reply

    with pytest.raises(S7ReturnValueError, match=f"0x{_SHORT_ERROR:016X}") as caught:
        clock_from_reply(decode(family, _refusal(_SHORT_ERROR)))
    assert caught.value.return_value == _SHORT_ERROR


def test_plcsim_reply_is_kept_whole_too() -> None:
    payload = _refusal(_SHORT_ERROR)
    assert _sync_payload(KeyFamily.PLCSIM, payload) == payload


# --- Emulator round trip -------------------------------------------------------------

FINGERPRINTS = {KeyFamily.S7_1500: "00:0448ACCBD5A0BFD2", KeyFamily.S7_1200: "01:BD426B091F08731A"}


@pytest.fixture(
    params=[(f, rv) for f in FAMILIES for rv in (_SHORT_ERROR, _ACCESS_DENIED)], ids=lambda p: f"{p[0].name}-0x{p[1]:X}"
)
def refusing_server(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Generator[S7CommPlusServer, None, None]:
    """A keyed emulator that refuses the clock read with the given return value."""
    from s7commplus.v1_session_key import handshake

    family, return_value = request.param
    # The emulator does not own Siemens' private key: fix the negotiated key.
    monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
    monkeypatch.setattr(server_module, "_ACCESS_DENIED_RETURN_VALUE", return_value)
    server = S7CommPlusServer(
        public_key_fingerprint=FINGERPRINTS[family], session_challenge=bytes(range(20)), session_key=SESSION_KEY
    )
    server.refused_reads = {Ids.CPU_COMMON_TIME}
    server.return_value = return_value  # type: ignore[attr-defined]
    server.register_raw_db(1, bytearray(range(16)))
    server.start(port=0)
    time.sleep(0.1)
    yield server
    server.stop()


def test_sync_client_reports_the_emulator_refusal(refusing_server: S7CommPlusServer) -> None:
    return_value: int = refusing_server.return_value  # type: ignore[attr-defined]
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=refusing_server.port)
    try:
        assert client._connection is not None and client._connection._session_key is not None
        with pytest.raises(S7ReturnValueError) as caught:
            client.get_plc_time()
        assert caught.value.return_value == return_value
        assert client.db_read(1, 0, 4) == bytes(range(4))
    finally:
        client.disconnect()


@pytest.mark.asyncio
async def test_async_client_reports_the_emulator_refusal(refusing_server: S7CommPlusServer) -> None:
    return_value: int = refusing_server.return_value  # type: ignore[attr-defined]
    client = S7CommPlusAsyncClient()
    await client.connect("127.0.0.1", port=refusing_server.port)
    try:
        assert client._connection is not None and client._connection._session_key is not None
        with pytest.raises(S7ReturnValueError) as caught:
            await client.get_plc_time()
        assert caught.value.return_value == return_value
        assert await client.db_read(1, 0, 4) == bytes(range(4))
    finally:
        await client.disconnect()
