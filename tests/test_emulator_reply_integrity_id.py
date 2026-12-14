"""The emulator answers with a real PLC's reply IntegrityId: the request's id plus its sequence number.

The rule and its two exceptions (the session activation is answered with twice its
sequence number, the S7-1200 challenge read with one plus it) come from lean-s7commplus
`replyIntegrityId` (LeanS7CommPlus/KeyedSession.lean, docs/plans/implementation.md,
"Reply IntegrityId values"), found on about 1,500 captured keyed replies. The request ids,
sequence numbers and reply ids below are the ones listed there and in its Tests.lean
(`testReplyIntegrityIds`, `testReplyIntegrityIdSessions`), except one pair from the task
that asked for this change: TIA Portal on the CPU 1211C, request id 7 at sequence 12
answered with 19. Its function is not recorded there; it is checked as a read here.
"""

import struct
import time
from collections.abc import Callable, Generator
from typing import Any, Optional

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.client import S7CommPlusClient, _build_explore_request, _build_read_payload, _build_write_payload
from s7commplus.codec import encode_header
from s7commplus.connection import (
    _build_get_var_substreamed_payload,
    _build_session_activate_payload,
    _build_set_variable_payload,
    _build_v1_get_var_substreamed_payload,
    _build_v1_legitimation_payload,
)
from s7commplus.protocol import DataType, FunctionCode, Ids, LegitimationId, Opcode, ProtocolVersion
from s7commplus.server import S7CommPlusServer, _keyed_reply_integrity_id, _reply_integrity_id
from s7commplus.subscription import SubscriptionItem, build_delete_subscription_request, build_subscription_request
from s7commplus.v1_session_key.keys import KeyFamily
from s7commplus.vlq import encode_uint32_vlq

SESSION = 0x70400000
CHALLENGE = bytes(range(20))
SESSION_KEY = bytes(range(24))
FINGERPRINTS = {KeyFamily.S7_1500: "00:0448ACCBD5A0BFD2", KeyFamily.S7_1200: "01:BD426B091F08731A"}


def with_id(payload: bytes, tail: int, integrity_id: int) -> bytes:
    """Splice an IntegrityId before the last ``tail`` bytes, as `SessionCore._encode_request` does."""
    return payload[: len(payload) - tail] + encode_uint32_vlq(integrity_id) + payload[len(payload) - tail :]


def frame(function_code: int, sequence: int, request_data: bytes, version: int = ProtocolVersion.V2) -> bytes:
    """A request frame with the 14-byte header and ``request_data`` after it."""
    request = struct.pack(">BHHHHIB", Opcode.REQUEST, 0, function_code, 0, sequence, SESSION, 0x34) + request_data
    return encode_header(version, len(request)) + request


def _subscription() -> tuple[bytes, int]:
    item = SubscriptionItem(access_area=Ids.DB_ACCESS_AREA_BASE + 1, access_sub_area=Ids.DB_VALUE_ACTUAL, lids=[1])
    return build_subscription_request(0x70000001, [item])


# (label, function code, payload without the id, the id's tail) for every request layout
# s7commplus's clients send with an IntegrityId.
_LEGITIMATION_BLOB = bytes(range(247)) + b"\xff"  # ends with a byte whose high bit is set
REQUESTS: list[tuple[str, int, bytes, int]] = [
    ("read", FunctionCode.GET_MULTI_VARIABLES, _build_read_payload([(1, 0, 4)], ProtocolVersion.V1), 4),
    ("read, V2 qualifier", FunctionCode.GET_MULTI_VARIABLES, _build_read_payload([(1, 0, 4), (7, 2, 2)]), 4),
    ("write", FunctionCode.SET_MULTI_VARIABLES, _build_write_payload([(1, 0, b"\xff\x80", DataType.BLOB)]), 4),
    ("EXPLORE", FunctionCode.EXPLORE, _build_explore_request(3, [Ids.OBJECT_VARIABLE_TYPE_NAME, 2521]), 5),
    ("GetVarSubStreamed", FunctionCode.GET_VAR_SUBSTREAMED, _build_get_var_substreamed_payload(SESSION, 1842), 4),
    ("SetVariable", FunctionCode.SET_VARIABLE, _build_set_variable_payload(SESSION, 1830, b"\x00\x14\x00\x01\xff"), 4),
    (
        "legitimation",
        FunctionCode.SET_VAR_SUBSTREAMED,
        _build_v1_legitimation_payload(SESSION, 3, _LEGITIMATION_BLOB, KeyFamily.S7_1200),
        4,
    ),
    ("DeleteObject", FunctionCode.DELETE_OBJECT, build_delete_subscription_request(0x70000001, ProtocolVersion.V1), 4),
    ("CreateObject (subscription)", FunctionCode.CREATE_OBJECT, _subscription()[0], len(_subscription()[0]) - 11),
]
IDS = [0, 1, 63, 127, 128, 129, 16383, 16384, 0x7FFFFFFF, 0xFFFFFFFF]


@pytest.mark.parametrize(("label", "function_code", "payload", "tail"), REQUESTS, ids=[r[0] for r in REQUESTS])
@pytest.mark.parametrize("sequence", [1, 66, 0xFFFF])
@pytest.mark.parametrize("request_id", IDS)
def test_reply_id_is_the_request_id_plus_the_sequence_number(
    label: str, function_code: int, payload: bytes, tail: int, sequence: int, request_id: int
) -> None:
    request_data = with_id(payload, tail, request_id)
    assert _reply_integrity_id(function_code, sequence, request_data) == (request_id + sequence) & 0xFFFFFFFF


# (label, function code, payload, tail, request id, sequence, reply id) from lean-s7commplus.
CAPTURED = [
    ("CPU 1214C protection-level read", FunctionCode.GET_VAR_SUBSTREAMED, REQUESTS[4][2], 4, 1, 4, 5),
    ("CPU 1214C DB read", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[0][2], 4, 2, 5, 7),
    ("CPU 1211C read", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[0][2], 4, 2, 3, 5),
    ("CPU 1211C legitimation", FunctionCode.SET_VAR_SUBSTREAMED, REQUESTS[6][2], 4, 0, 3, 3),
    ("CPU 1211C EXPLORE", FunctionCode.EXPLORE, REQUESTS[3][2], 5, 2, 3, 5),
    ("CPU 1211C write after a skip", FunctionCode.SET_MULTI_VARIABLES, REQUESTS[2][2], 4, 1, 3, 4),
    ("TIA Portal on the CPU 1211C (function unrecorded)", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[0][2], 4, 7, 12, 19),
    ("CPU 1512SP F-1 PN FW V1.8.4 write", FunctionCode.SET_MULTI_VARIABLES, REQUESTS[2][2], 4, 3, 4, 7),
    ("CPU 1512SP F-1 PN FW V1.8.4 renewal", FunctionCode.SET_VARIABLE, REQUESTS[5][2], 4, 3, 5, 8),
    ("CPU 1512SP F-1 PN FW V1.8.4 read", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[0][2], 4, 2, 6, 8),
    ("CPU 1512SP F-1 PN FW V1.8.4 refused EXPLORE", FunctionCode.EXPLORE, REQUESTS[3][2], 5, 23, 28, 51),
    ("CPU 1511-1 PN FW V2.9.9 read over TLS", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[1][2], 4, 1, 4, 5),
    ("largest captured pair", FunctionCode.GET_MULTI_VARIABLES, REQUESTS[0][2], 4, 63, 66, 129),
]


@pytest.mark.parametrize(("label", "function_code", "payload", "tail", "request_id", "sequence", "reply_id"), CAPTURED)
def test_captured_reply_ids(
    label: str, function_code: int, payload: bytes, tail: int, request_id: int, sequence: int, reply_id: int
) -> None:
    assert _reply_integrity_id(function_code, sequence, with_id(payload, tail, request_id)) == reply_id


@pytest.mark.parametrize(("sequence", "reply_id"), [(3, 6), (2, 4), (200, 400)])
@pytest.mark.parametrize("request_id", [0, 5, 300])
def test_the_session_activation_is_answered_with_twice_its_sequence_number(sequence: int, reply_id: int, request_id: int) -> None:
    """The CPU 1214C fixture (sequence 3: 6) and CPU 1512SP F-1 PN FW V1.8.4 (sequence 2: 4)."""
    payload = with_id(_build_session_activate_payload(SESSION, sequence), 3, request_id)
    assert _reply_integrity_id(FunctionCode.SET_VARIABLE, sequence, payload) == reply_id


@pytest.mark.parametrize(("sequence", "reply_id"), [(2, 3), (4, 5)])
def test_the_s7_1200_challenge_read_is_answered_with_one_plus_its_sequence_number(sequence: int, reply_id: int) -> None:
    """CPU 1211C FW V4.5.2: the V1-layout challenge read with read id 0 at sequence 2 is answered with 3."""
    payload = _build_v1_get_var_substreamed_payload(KeyFamily.S7_1200, SESSION, LegitimationId.SERVER_SESSION_REQUEST, sequence)
    assert _reply_integrity_id(FunctionCode.GET_VAR_SUBSTREAMED, sequence, with_id(payload, 3, 0)) == reply_id


@pytest.mark.parametrize(
    ("function_code", "request_data"),
    [
        (FunctionCode.GET_MULTI_VARIABLES, b""),
        (FunctionCode.DELETE_OBJECT, bytes(4)),  # the DeleteObject that closes the session
        (FunctionCode.CREATE_OBJECT, struct.pack(">I", 0) + b"\x00\x04\x00" + bytes(4)),  # no id after the set
        (FunctionCode.SET_VAR_SUBSTREAMED, b"\x00\x01\x02"),  # truncated
        (FunctionCode.GET_MULTI_VARIABLES, b"\x81\x82\x83\x84\x85\x86" + bytes(4)),  # no VLQ ends before the fill
    ],
)
def test_a_request_without_an_id_gives_none(function_code: int, request_data: bytes) -> None:
    assert _reply_integrity_id(function_code, 1, request_data) is None


# -- Byte-exact replies --


def test_v2_read_reply_matches_the_tls_capture() -> None:
    """CPU 1511-1 PN FW V2.9.9 over TLS: read id 1 at sequence 4, reply `… 00 00 05 00000000`."""
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    server.register_raw_db(1, bytearray(range(16)))
    request = frame(FunctionCode.GET_MULTI_VARIABLES, 4, with_id(_build_read_payload([(1, 2, 4)]), 4, 1))
    read, _ = server._process_request(request, SESSION, integrity_id_read=99)
    assert read is not None
    assert read[10:] == bytes.fromhex("0001001400040203040500000500000000")


@pytest.mark.parametrize(
    ("label", "function_code", "payload", "tail"), [r for r in REQUESTS if r[1] != FunctionCode.CREATE_OBJECT]
)
def test_v2_replies_end_with_the_reply_id(label: str, function_code: int, payload: bytes, tail: int) -> None:
    """Over TLS the id stays where the emulator put it: last, or before four zero bytes for reads and writes."""
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    server.register_raw_db(1, bytearray(16))
    request = frame(function_code, 66, with_id(payload, tail, 63))
    reply, _ = server._process_request(request, SESSION, integrity_id_read=99, integrity_id_write=99)
    assert reply is not None
    fill = bytes(4) if function_code in (FunctionCode.GET_MULTI_VARIABLES, FunctionCode.SET_MULTI_VARIABLES) else b""
    assert reply.endswith(encode_uint32_vlq(129) + fill)


def test_v3_replies_keep_the_counter() -> None:
    """A V3 (TLS) client sends no IntegrityId, so the emulator does not look for one."""
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V3)
    server.register_raw_db(1, bytearray(16))
    request = frame(FunctionCode.GET_MULTI_VARIABLES, 4, _build_read_payload([(1, 2, 4)]))
    read, _ = server._process_request(request, SESSION, integrity_id_read=9)
    assert read is not None
    assert read.endswith(b"\x09" + bytes(4))


def _keyed_server(family: KeyFamily) -> S7CommPlusServer:
    server = S7CommPlusServer(public_key_fingerprint=FINGERPRINTS[family], session_key=SESSION_KEY)
    server.register_raw_db(1, bytearray(range(16)))
    return server


def _keyed_reply(server: S7CommPlusServer, function_code: int, sequence: int, request_data: bytes) -> bytes:
    request = frame(function_code, sequence, request_data, ProtocolVersion.V1)
    response, _ = server._process_request(request, SESSION)
    assert response is not None
    return server._keyed_response(request, response, function_code, counter=99)


def test_keyed_family_01_write_reply_ends_like_a_cpu_1211c() -> None:
    """A family-01 write reply: return value, item errors, the id, four zero bytes (#136, #286).

    The value 4 is that of a CPU 1211C FW V4.5.2 write with write id 1 at sequence 3
    (lean-s7commplus `testReplyIntegrityIdSessions`); the bytes are the layout a CPU 1214C
    FW V4.2 sent (`00 00 06 00000000`, #136), not a capture of that write.
    """
    server = _keyed_server(KeyFamily.S7_1200)
    payload = with_id(_build_write_payload([(1, 0, b"\x2a", DataType.BLOB)], ProtocolVersion.V1), 4, 1)
    assert _keyed_reply(server, FunctionCode.SET_MULTI_VARIABLES, 3, payload)[10:] == bytes.fromhex("00000400000000")


def test_keyed_legitimation_reply_ends_like_a_cpu_1211c() -> None:
    """The CPU 1211C answered the legitimation (id 0, sequence 3) with its return value, `03`, `00000000`."""
    server = _keyed_server(KeyFamily.S7_1200)
    payload = with_id(_build_v1_legitimation_payload(SESSION, 3, _LEGITIMATION_BLOB, KeyFamily.S7_1200), 4, 0)
    assert _keyed_reply(server, FunctionCode.SET_VAR_SUBSTREAMED, 3, payload)[10:] == bytes.fromhex("000300000000")


def test_keyed_family_01_read_reply_ends_with_the_reply_id() -> None:
    server = _keyed_server(KeyFamily.S7_1200)
    payload = with_id(_build_read_payload([(1, 2, 4)], ProtocolVersion.V1), 4, 63)
    reply = _keyed_reply(server, FunctionCode.GET_MULTI_VARIABLES, 66, payload)
    assert reply[10:] == bytes.fromhex("000100140004020304050000") + encode_uint32_vlq(129)


# -- Key family 00 (#289) --
#
# A CPU 1512SP F-1 PN FW V1.8.4 and a CPU 1511-1 PN FW V2.9.9 end every captured
# GetMultiVariables, SetMultiVariables, SetVariable and GetVarSubstreamed reply with the
# IntegrityId and four zero bytes, after a body that starts with the return value
# (lean-s7commplus docs/plans/implementation.md, "Captured on 2026-12-06"). The ids are
# lean-s7commplus's captured pairs (CAPTURED above); the bodies are the emulator's own.


def test_keyed_family_00_read_reply_ends_like_a_cpu_1512sp() -> None:
    """CPU 1512SP F-1 PN FW V1.8.4: read id 2 at sequence 6 answered with 8."""
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_read_payload([(1, 2, 4)], ProtocolVersion.V1), 4, 2)
    reply = _keyed_reply(server, FunctionCode.GET_MULTI_VARIABLES, 6, payload)
    assert reply[10:] == bytes.fromhex("000100140004020304050000" + "08" + "00000000")


def test_keyed_family_00_write_reply_starts_with_the_return_value() -> None:
    """CPU 1512SP F-1 PN FW V1.8.4: write id 3 at sequence 4 answered with 7 (#289)."""
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_write_payload([(1, 0, b"\x2a", DataType.BLOB)], ProtocolVersion.V1), 4, 3)
    reply = _keyed_reply(server, FunctionCode.SET_MULTI_VARIABLES, 4, payload)
    # Return value 0, the end of the item error list, the id, four zero bytes.
    assert reply[10:] == bytes.fromhex("0000" + "07" + "00000000")


def test_keyed_family_00_write_reply_with_a_two_byte_id() -> None:
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_write_payload([(1, 0, b"\x2a", DataType.BLOB)], ProtocolVersion.V1), 4, 63)
    reply = _keyed_reply(server, FunctionCode.SET_MULTI_VARIABLES, 66, payload)
    assert reply[10:] == bytes.fromhex("0000") + encode_uint32_vlq(129) + bytes(4)


def test_keyed_family_00_set_variable_reply_ends_with_the_reply_id() -> None:
    """CPU 1512SP F-1 PN FW V1.8.4 renewal: SetVariable id 3 at sequence 5 answered with 8."""
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_set_variable_payload(SESSION, 1830, b"\x00\x14\x00\x01\xff"), 4, 3)
    reply = _keyed_reply(server, FunctionCode.SET_VARIABLE, 5, payload)
    # The emulator refuses this address (return value 0x04B1); the return value still comes first.
    assert reply[10:] == bytes.fromhex("8931" + "08" + "00000000")


def test_keyed_family_00_activation_reply_ends_with_twice_the_sequence_number() -> None:
    """CPU 1512SP F-1 PN FW V1.8.4: the activation at sequence 2 is answered with id 4, after the return value."""
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_session_activate_payload(SESSION, 2), 3, 0)
    assert _keyed_reply(server, FunctionCode.SET_VARIABLE, 2, payload)[10:] == bytes.fromhex("00" + "04" + "00000000")


def test_keyed_family_00_get_var_substreamed_reply_ends_with_the_reply_id() -> None:
    server = _keyed_server(KeyFamily.S7_1500)
    payload = with_id(_build_get_var_substreamed_payload(SESSION, 1842), 4, 1)
    reply = _keyed_reply(server, FunctionCode.GET_VAR_SUBSTREAMED, 4, payload)
    # Return value 0, the zero marker, an empty BLOB, the id 5 (read id 1 at sequence 4), four zero bytes.
    assert reply[10:] == bytes.fromhex("0000100200" + "05" + "00000000")


@pytest.mark.parametrize(
    ("function_code", "payload", "tail"),
    [(r[1], r[2], r[3]) for r in REQUESTS if r[1] in (FunctionCode.EXPLORE, FunctionCode.SET_VAR_SUBSTREAMED)],
    ids=["EXPLORE", "legitimation"],
)
def test_keyed_family_00_keeps_the_uncaptured_layouts(function_code: int, payload: bytes, tail: int) -> None:
    """No family-00 capture changes these: they end as on family 01."""
    replies = []
    for family in (KeyFamily.S7_1500, KeyFamily.S7_1200):
        replies.append(_keyed_reply(_keyed_server(family), function_code, 66, with_id(payload, tail, 63)))
    assert replies[0] == replies[1]


def test_plcsim_keeps_the_counter() -> None:
    """No capture fixes PLCSIM's values, and its write replies are not where PLCSIM puts them."""
    server = S7CommPlusServer(public_key_fingerprint="03:09013727CCBFBF3C", session_key=SESSION_KEY)
    server.register_raw_db(1, bytearray(16))
    payload = with_id(_build_write_payload([(1, 0, b"\x2a", DataType.BLOB)], ProtocolVersion.V1), 4, 5)
    request = frame(FunctionCode.SET_MULTI_VARIABLES, 9, payload, ProtocolVersion.V1)
    response, _ = server._process_request(request, SESSION)
    assert response is not None
    assert server._keyed_response(request, response, FunctionCode.SET_MULTI_VARIABLES, counter=0)[10:11] == b"\x00"


def test_keyed_reply_id_of_a_short_frame_is_none() -> None:
    assert _keyed_reply_integrity_id(b"\x72\x03") is None
    assert _keyed_reply_integrity_id(encode_header(ProtocolVersion.V1, 3) + b"\x31\x00\x00") is None


# -- Whole sessions with the sync and async clients --


# Where the emulator puts the reply id in a keyed session: "lead", "last", or "fill" (before four zero bytes).
def _place(family: KeyFamily, function_code: int) -> str:
    if family == KeyFamily.S7_1500 and function_code in (
        FunctionCode.GET_MULTI_VARIABLES,
        FunctionCode.SET_MULTI_VARIABLES,
        FunctionCode.SET_VARIABLE,
        FunctionCode.GET_VAR_SUBSTREAMED,
    ):
        return "fill"
    if function_code in (FunctionCode.GET_MULTI_VARIABLES, FunctionCode.GET_VAR_SUBSTREAMED, FunctionCode.EXPLORE):
        return "last"
    if function_code == FunctionCode.SET_VAR_SUBSTREAMED:
        return "fill"
    if family == KeyFamily.S7_1200 and function_code in (FunctionCode.SET_MULTI_VARIABLES, FunctionCode.SET_VARIABLE):
        return "fill"
    if function_code == FunctionCode.CREATE_OBJECT:  # a subscription, on both families
        return "fill"
    return "lead"


class _Recorder:
    """Record each request's function, sequence number and IntegrityId, and each raw reply payload."""

    def __init__(self, connection: Any) -> None:
        self.sent: list[tuple[int, int, Optional[int], bool]] = []
        self.replies: list[bytes] = []
        encode: Callable[..., Any] = connection._encode_request
        decode_payload: Callable[[int, bytes], bytes] = connection._response_payload

        def encode_request(function_code: int, payload: bytes, integrity_tail: int) -> Any:
            ids = connection._uses_integrity_id()
            reads = function_code in _READS
            request_id = (connection._integrity_id_read if reads else connection._integrity_id_write) if ids else None
            pending = encode(function_code, payload, integrity_tail)
            activation = function_code == FunctionCode.SET_VARIABLE and integrity_tail == 3
            self.sent.append((function_code, pending.sequence, request_id, activation))
            return pending

        def response_payload(function_code: int, payload: bytes) -> bytes:
            self.replies.append(payload)
            return decode_payload(function_code, payload)

        connection._encode_request = encode_request
        connection._response_payload = response_payload

    def check(self, family: KeyFamily) -> int:
        """Check every keyed reply's id; return how many were checked."""
        checked = 0
        for (function_code, sequence, request_id, activation), reply in zip(self.sent, self.replies):
            if request_id is None:
                continue
            expected = 2 * sequence if activation else request_id + sequence
            encoded = encode_uint32_vlq(expected)
            place = _place(family, function_code)
            if place == "lead":
                assert reply.startswith(encoded), (function_code, sequence, request_id, reply.hex())
            elif place == "fill":
                assert reply.endswith(encoded + bytes(4)), (function_code, sequence, request_id, reply.hex())
            else:
                assert reply.endswith(encoded), (function_code, sequence, request_id, reply.hex())
            checked += 1
        return checked


_READS = {FunctionCode.GET_MULTI_VARIABLES, FunctionCode.GET_VAR_SUBSTREAMED, FunctionCode.EXPLORE}


@pytest.fixture(params=[KeyFamily.S7_1500, KeyFamily.S7_1200], ids=["family-00", "family-01"])
def keyed_server(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Generator[S7CommPlusServer, None, None]:
    # The emulator does not own Siemens' private key: fix the negotiated key.
    from s7commplus.v1_session_key import handshake, legitimation

    monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
    monkeypatch.setattr(legitimation, "solve_legitimate_challenge_real_plc", lambda *args: bytes(248))
    server = S7CommPlusServer(
        public_key_fingerprint=FINGERPRINTS[request.param], session_challenge=CHALLENGE, session_key=SESSION_KEY
    )
    server.family = request.param  # type: ignore[attr-defined]
    server.register_raw_db(1, bytearray(range(16)))
    server.start(port=0)
    time.sleep(0.1)
    yield server
    server.stop()


def test_sync_client_session_gets_real_reply_ids(keyed_server: S7CommPlusServer) -> None:
    family: KeyFamily = keyed_server.family  # type: ignore[attr-defined]
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=keyed_server.port)
    try:
        assert client._connection is not None
        recorder = _Recorder(client._connection)
        for _ in range(3):
            assert client.db_read(1, 0, 4) == bytes(range(4))
        # Family 00 too (#289): its write reply starts with the return value.
        client.db_write(1, 4, b"\xaa\xbb")
        client.db_write(1, 6, b"\xcc")
        assert client.db_read(1, 4, 3) == b"\xaa\xbb\xcc"
        client.list_datablocks()
        assert recorder.check(family) >= 7
    finally:
        client.disconnect()


@pytest.mark.asyncio
async def test_async_client_session_gets_real_reply_ids(keyed_server: S7CommPlusServer) -> None:
    family: KeyFamily = keyed_server.family  # type: ignore[attr-defined]
    client = S7CommPlusAsyncClient()
    await client.connect("127.0.0.1", port=keyed_server.port)
    try:
        assert client._connection is not None
        recorder = _Recorder(client._connection)
        for _ in range(3):
            assert await client.db_read(1, 0, 4) == bytes(range(4))
        await client.db_write(1, 4, b"\xaa\xbb")
        await client.db_write(1, 6, b"\xcc")
        assert await client.db_read(1, 4, 3) == b"\xaa\xbb\xcc"
        assert recorder.check(family) >= 6
    finally:
        await client.disconnect()


def test_session_setup_with_a_password_gets_real_reply_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    """The handshake itself: the S7-1200 challenge read (1 + sequence) and the legitimation (id + sequence)."""
    from s7commplus.v1_session_key import handshake, legitimation

    monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
    monkeypatch.setattr(legitimation, "solve_legitimate_challenge_real_plc", lambda *args: _LEGITIMATION_BLOB)
    server = S7CommPlusServer(
        public_key_fingerprint=FINGERPRINTS[KeyFamily.S7_1200], session_challenge=CHALLENGE, session_key=SESSION_KEY
    )
    seen: list[tuple[int, int, bytes, bytes]] = []
    keyed_response = server._keyed_response

    def record(request: bytes, response: bytes, func_code: int, counter: int) -> bytes:
        reply = keyed_response(request, response, func_code, counter)
        # The frame header is 4 bytes; the sequence number is at offset 7 of the request header.
        seen.append((func_code, struct.unpack_from(">H", request, 4 + 7)[0], request[4 + 14 :], reply[10:]))
        return reply

    server._keyed_response = record  # type: ignore[method-assign]
    server.start(port=0)
    time.sleep(0.1)
    client = S7CommPlusClient()
    try:
        client.connect("127.0.0.1", port=server.port, password="secret")
        address = encode_uint32_vlq(LegitimationId.SERVER_SESSION_REQUEST)
        challenge = [
            (sequence, reply)
            for function, sequence, request, reply in seen
            if function == FunctionCode.GET_VAR_SUBSTREAMED and request[7 : 7 + len(address)] == address
        ]
        blob = [(sequence, reply) for function, sequence, _, reply in seen if function == FunctionCode.SET_VAR_SUBSTREAMED]
        sequence, reply = challenge[0]
        assert reply.endswith(encode_uint32_vlq(1 + sequence))
        sequence, reply = blob[0]
        # The client's write counter is 0 at the legitimation.
        assert reply == b"\x00" + encode_uint32_vlq(sequence) + bytes(4)
    finally:
        client.disconnect()
        server.stop()
