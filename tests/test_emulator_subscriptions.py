"""Data subscriptions against the emulator: create, notifications, credit, delete and stop.

Every session kind the clients use is covered: plain V1, V2 over TLS, and V1 SessionKey
sessions with key family 00 (S7-1500) and 01 (S7-1200). The notification layout comes from
the TIA Portal capture in GH-710 (pinned byte for byte below), the second object id of the
session CreateObject reply from a CPU 1215C capture; the rest follows the clients (see the
"Data subscriptions" comment in s7commplus/server.py).
"""

import asyncio
import os
import struct
from collections.abc import Generator
from typing import Any

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.catalog import SymbolicTag
from s7commplus.client import S7CommPlusClient
from s7commplus.codec import encode_header, parse_create_object_session_id
from s7commplus.error import S7Error, S7RequestError, S7TimeoutError
from s7commplus.protocol import DataType, FunctionCode, Ids, Opcode, ProtocolVersion
from s7commplus.server import (
    _OBJECT_NOT_FOUND,
    _SUBSCRIPTION_REFUSED,
    DataBlock,
    S7CommPlusServer,
    _parse_subscription_request,
    _SessionObjects,
    _Subscription,
    _SubscriptionItem,
)
from s7commplus.subscription import (
    SubscriptionItem,
    build_delete_subscription_request,
    build_subscription_request,
    parse_subscription_notification,
)
from s7commplus.typeinfo import Softdatatype
from s7commplus.v1_session_key.keys import KeyFamily
from s7commplus.vlq import decode_uint64_vlq, encode_uint32_vlq

from .test_emulator_reply_integrity_id import CHALLENGE, FINGERPRINTS, SESSION_KEY
from .test_s7_tls import _generate_self_signed_cert

# DB1: an Int at bytes 0..1 reached by its LID path (2,), and bytes 4..5 as a ClassicBlob range.
COUNT = SymbolicTag("DB1.Count", Ids.DB_ACCESS_AREA_BASE + 1, (2,), Softdatatype.INT, DataType.INT)
RANGE = f"{Ids.DB_ACCESS_AREA_BASE + 1:08X}.{Ids.LID_OMS_STB_CLASSIC_BLOB:X}.4.2"
MISSING = f"{Ids.DB_ACCESS_AREA_BASE + 9:08X}.2"  # DB9 is not registered
SESSIONS = ["plain", "tls", "family-00", "family-01"]
WAIT = 3.0  # seconds a notification may take; the subscriptions sample every 20 ms


def _server(kind: str) -> S7CommPlusServer:
    if kind == "plain":
        return S7CommPlusServer()
    if kind == "tls":
        return S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    family = KeyFamily.S7_1500 if kind == "family-00" else KeyFamily.S7_1200
    return S7CommPlusServer(public_key_fingerprint=FINGERPRINTS[family], session_challenge=CHALLENGE, session_key=SESSION_KEY)


@pytest.fixture(params=SESSIONS)
def session(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Generator[dict[str, Any], None, None]:
    """A running emulator of one session kind with DB1, and the keyword arguments to connect to it."""
    kind: str = request.param
    if kind.startswith("family"):
        # The emulator does not own Siemens' private key: fix the negotiated key.
        from s7commplus.v1_session_key import handshake, legitimation

        monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
        monkeypatch.setattr(legitimation, "solve_legitimate_challenge_real_plc", lambda *args: bytes(248))
    server = _server(kind)
    db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    connect: dict[str, Any] = {}
    cert_files: tuple[str, ...] = ()
    if kind == "tls":
        cert_files = _generate_self_signed_cert()
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert_files[0], tls_key=cert_files[1])
        connect = {"use_tls": True, "tls_ca": cert_files[0]}
    else:
        server.start(host="127.0.0.1", port=0)
    try:
        yield {"kind": kind, "server": server, "db": db, "connect": connect}
    finally:
        server.stop()
        for path in cert_files:
            os.unlink(path)


def _items() -> list[Any]:
    return [SubscriptionItem.from_tag(COUNT, reference_id=7), RANGE]


def test_sync_client_subscription_lifecycle(session: dict[str, Any]) -> None:
    server: S7CommPlusServer = session["server"]
    db: DataBlock = session["db"]
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=server.port, **session["connect"])
    try:
        assert client._connection is not None
        if session["kind"] == "tls":
            assert client._connection.tls_active
        elif session["kind"].startswith("family"):
            assert client._connection._session_key == SESSION_KEY
        assert client._connection.subscription_container_id != 0

        subscription_id = client.create_subscription(_items(), cycle_ms=20)
        initial = client.receive_subscription_notification(subscription_id, timeout=WAIT)
        assert initial.sequence_number == 1
        assert initial.decoded_values == {7: 0, 2: b"\x00\x00"}

        # A server-side write is sent with only the item that changed.
        db.write(0, struct.pack(">h", -2))
        changed = client.receive_subscription_notification(subscription_id, timeout=WAIT)
        assert changed.decoded_values == {7: -2}
        assert changed.sequence_number == 2

        # Past the default credit limit of 10: the client grants more with its
        # fire-and-forget SetVariable, which the emulator takes without a reply.
        for value in range(12):
            db.write(4, bytes([0x10, value]))
            notification = client.receive_subscription_notification(subscription_id, timeout=WAIT)
            assert notification.values == {2: bytes([0x10, value])}
        assert notification.credit_tick == 14
        assert client.db_read(1, 0, 2) == struct.pack(">h", -2)  # the session still answers
        assert client.subscription_diagnostics(subscription_id).missed_sequence_updates == 0

        client.delete_subscription(subscription_id)
        db.write(0, b"\x00\x07")
        with pytest.raises(S7TimeoutError):
            client.receive_subscription_notification(timeout=0.3)

        # The container is still there: a new subscription starts from its initial values.
        second = client.create_subscription([SubscriptionItem.from_tag(COUNT, reference_id=7)], cycle_ms=20)
        assert second != subscription_id
        assert client.receive_subscription_notification(second, timeout=WAIT).decoded_values == {7: 7}
    finally:
        client.disconnect()


@pytest.mark.asyncio
async def test_async_client_subscription_lifecycle(session: dict[str, Any]) -> None:
    server: S7CommPlusServer = session["server"]
    db: DataBlock = session["db"]
    client = S7CommPlusAsyncClient()
    await client.connect("127.0.0.1", port=server.port, **session["connect"])
    try:
        assert client.subscription_container_id != 0
        subscription_id = await client.create_subscription(_items(), cycle_ms=20)
        initial = await client.receive_subscription_notification(subscription_id, timeout=WAIT)
        assert initial.decoded_values == {7: 0, 2: b"\x00\x00"}

        await asyncio.to_thread(db.write, 0, struct.pack(">h", 1234))
        changed = await client.receive_subscription_notification(subscription_id, timeout=WAIT)
        assert changed.decoded_values == {7: 1234}

        for value in range(12):
            await asyncio.to_thread(db.write, 4, bytes([0x20, value]))
            notification = await client.receive_subscription_notification(subscription_id, timeout=WAIT)
            assert notification.values == {2: bytes([0x20, value])}
        assert notification.credit_tick == 14
        assert await client.db_read(1, 0, 2) == struct.pack(">h", 1234)

        await client.delete_subscription(subscription_id)
        await asyncio.to_thread(db.write, 0, b"\x00\x09")
        with pytest.raises(S7TimeoutError):
            await client.receive_subscription_notification(timeout=0.3)
    finally:
        await client.disconnect()


@pytest.fixture
def plain_server() -> Generator[S7CommPlusServer, None, None]:
    """A plain V1 emulator with DB1, for what does not depend on the session kind."""
    server = S7CommPlusServer()
    server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    server.start(host="127.0.0.1", port=0)
    try:
        yield server
    finally:
        server.stop()


def test_unservable_item_is_sent_as_an_error(plain_server: S7CommPlusServer) -> None:
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=plain_server.port)
    try:
        subscription_id = client.create_subscription([SubscriptionItem.from_tag(COUNT, reference_id=7), MISSING], cycle_ms=20)
        initial = client.receive_subscription_notification(subscription_id, timeout=WAIT)
        assert initial.decoded_values == {7: 0}
        assert initial.errors == {2: 0x13}
    finally:
        client.disconnect()


def test_alarm_subscriptions_are_refused(plain_server: S7CommPlusServer) -> None:
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=plain_server.port)
    try:
        with pytest.raises(S7RequestError, match="Alarm subscription failed"):
            client.create_alarm_subscription(language_ids=None, domains=None)
        client.create_subscription([SubscriptionItem.from_tag(COUNT)], cycle_ms=20)  # data still works
    finally:
        client.disconnect()


class _OverridingServer(S7CommPlusServer):
    """Overrides the reply hooks with their long-standing signatures, as s7commplus-lean's
    TLS integration server (`LegitimatingServer` in tls/integration.py) does."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        self.calls.append("create")
        return super()._handle_create_object(seq_num, request_data)

    def _handle_delete_object(self, seq_num: int, session_id: int) -> bytes:
        self.calls.append("delete")
        return super()._handle_delete_object(seq_num, session_id)


def test_subclass_hooks_keep_their_signatures() -> None:
    """Regression: passing the session's objects to these hooks broke subclasses that
    override them, and the emulator dropped their connection (s7commplus-lean#68)."""
    server = _OverridingServer()
    server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    server.start(host="127.0.0.1", port=0)
    client = S7CommPlusClient()
    try:
        client.connect("127.0.0.1", port=server.port)
        subscription_id = client.create_subscription([SubscriptionItem.from_tag(COUNT, reference_id=7)], cycle_ms=20)
        assert client.receive_subscription_notification(subscription_id, timeout=WAIT).decoded_values == {7: 0}
        client.delete_subscription(subscription_id)
        assert client.db_read(1, 0, 2) == bytes(2)
    finally:
        client.disconnect()
        server.stop()
    assert server.calls[:2] == ["create", "delete"]


def test_stop_with_an_active_subscription_closes_the_session(plain_server: S7CommPlusServer) -> None:
    server = plain_server
    db = server.get_db(1)
    assert db is not None
    client = S7CommPlusClient()
    try:
        client.connect("127.0.0.1", port=server.port)
        subscription_id = client.create_subscription([SubscriptionItem.from_tag(COUNT)], cycle_ms=20)
        client.receive_subscription_notification(subscription_id, timeout=WAIT)
        handlers = list(server._client_threads)
        server.stop()
        # The handler leaves its sampling wait and closes the session: stop() did not just time out on it.
        assert handlers and not any(thread.is_alive() for thread in handlers)
        db.write(0, b"\x00\x01")  # no session left to notify; must not raise or block
        with pytest.raises(S7Error):
            client.receive_subscription_notification(subscription_id, timeout=WAIT)
    finally:
        server.stop()
        client.disconnect()


@pytest.mark.asyncio
async def test_async_stop_with_an_active_subscription_closes_the_session(plain_server: S7CommPlusServer) -> None:
    server = plain_server
    client = S7CommPlusAsyncClient()
    try:
        await client.connect("127.0.0.1", port=server.port)
        subscription_id = await client.create_subscription([SubscriptionItem.from_tag(COUNT)], cycle_ms=20)
        await client.receive_subscription_notification(subscription_id, timeout=WAIT)
        await asyncio.to_thread(server.stop)
        with pytest.raises(S7Error):
            await client.receive_subscription_notification(subscription_id, timeout=WAIT)
    finally:
        server.stop()
        await client.disconnect()


# -- Byte-exact layouts --


def test_notification_matches_the_gh_710_capture() -> None:
    """The TIA Portal watch notification of GH-710: subscription 0x70400025, sequence 5, three items."""
    captured = bytes.fromhex(
        "337040002504000000000000050192000000070014001801000006278ab08c18c456364dfc0d"
        "d0800000000f000000920000000800020092000000090001000000000000"
    )
    values = {
        7: bytes.fromhex("0014001801000006278ab08c18c456364dfc0dd0800000000f000000"),
        8: bytes.fromhex("000200"),
        9: bytes.fromhex("000100"),
    }
    server = S7CommPlusServer()
    server._read_address = lambda access_area, lids: values[lids[0]]  # type: ignore[method-assign]
    items = tuple(_SubscriptionItem(reference, Ids.DB_ACCESS_AREA_BASE + 1, (reference,)) for reference in values)
    # Unlimited credit, as in the capture (tick 0); four notifications already sent.
    subscription = _Subscription(0x70400025, 1, 0.1, -1, items, next_due=0.0, sequence=4)
    assert server._notification(subscription) == captured
    # A sample in which nothing changed sends nothing.
    assert server._notification(subscription) is None


def test_notification_parses_back() -> None:
    server = S7CommPlusServer()
    server.register_raw_db(1, bytearray(b"\x01\x02\x03\x04"))
    items = (_SubscriptionItem(3, Ids.DB_ACCESS_AREA_BASE + 1, (Ids.LID_OMS_STB_CLASSIC_BLOB, 1, 2)),)
    subscription = _Subscription(0x70000005, 9, 0.1, 10, items, next_due=0.0)
    payload = server._notification(subscription)
    assert payload is not None
    notification = parse_subscription_notification(encode_header(ProtocolVersion.V2, len(payload)) + payload)
    assert (notification.subscription_id, notification.change_counter, notification.credit_tick) == (0x70000005, 9, 1)
    assert notification.values == {3: b"\x02\x03"}
    assert notification.trailing_data == bytes(4)


def test_credit_pauses_at_the_limit_until_the_client_grants_more() -> None:
    server = S7CommPlusServer()
    db = server.register_raw_db(1, bytearray(1))
    items = (_SubscriptionItem(1, Ids.DB_ACCESS_AREA_BASE + 1, (Ids.LID_OMS_STB_CLASSIC_BLOB, 0, 1)),)
    subscription = _Subscription(0x70000005, 1, 0.1, 3, items, next_due=0.0)
    objects = _SessionObjects(subscriptions={0x70000005: subscription})
    ticks = []
    for value in range(5):
        db.write(0, bytes([value]))
        payload = server._notification(subscription)
        ticks.append(None if payload is None else payload[11])
    assert ticks == [1, 2, 3, None, None]
    # The client's credit SetVariable (`send_subscription_credit`), without its header.
    request = struct.pack(">I", 0x70000005) + b"\x01" + encode_uint32_vlq(Ids.SUBSCRIPTION_CREDIT_LIMIT)
    assert server._apply_subscription_credit(request + bytes([0x00, DataType.INT]) + struct.pack(">h", 5), objects)
    assert server._notification(subscription) is not None
    # Another object's SetVariable is not a credit grant.
    assert not server._apply_subscription_credit(struct.pack(">I", 0x70000006) + request[4:], objects)


def _request(function_code: int, sequence: int, request_data: bytes, session_id: int = 0x70400000) -> bytes:
    request = struct.pack(">BHHHHIB", Opcode.REQUEST, 0, function_code, 0, sequence, session_id, 0x34) + request_data
    return encode_header(ProtocolVersion.V1, len(request)) + request


def _create_request(container_id: int, integrity_id: int | None = None) -> bytes:
    payload, tail = build_subscription_request(container_id, [SubscriptionItem.from_tag(COUNT, reference_id=7)])
    if integrity_id is not None:
        payload = payload[: len(payload) - tail] + encode_uint32_vlq(integrity_id) + payload[len(payload) - tail :]
    return payload


def test_session_reply_carries_the_subscription_container() -> None:
    """Like a CPU 1215C FW V4.2 (`… 36 00 02 8735 8728 a1 …`): two object ids, the session then its container."""
    server = S7CommPlusServer()
    objects = _SessionObjects()
    reply = server._handle_create_object_request(1, b"", objects)
    object_ids, offset, return_value = parse_create_object_session_id(reply[10:])
    assert return_value == 0 and len(object_ids) == 2
    assert objects.containers == {object_ids[1]}
    assert reply[10 + offset] == 0xA1  # the session object follows the ids


@pytest.mark.parametrize("integrity_id", [None, 0, 5, 0x1080])  # 0x1080 starts with a 0xA1 byte
def test_subscription_request_parses(integrity_id: int | None) -> None:
    payload = _create_request(0x70000001, integrity_id)
    request = _parse_subscription_request(payload)
    assert request is not None
    assert (request.container_id, request.function_class, request.change_counter) == (0x70000001, 0, 1)
    assert (request.cycle_ms, request.credit_limit) == (100, 10)
    assert request.items == (_SubscriptionItem(7, Ids.DB_ACCESS_AREA_BASE + 1, (2,)),)


def test_subscription_request_rejects_truncation() -> None:
    payload = _create_request(0x70000001)
    assert _parse_subscription_request(b"") is None
    assert _parse_subscription_request(struct.pack(">I", 285) + bytes(20)) is None  # not a Subscription object
    for end in range(12, len(payload) - 5):  # every cut inside the object: refused or not a subscription
        try:
            _parse_subscription_request(payload[:end])
        except ValueError:
            continue


def test_create_in_an_unknown_container_and_bad_requests_are_refused() -> None:
    server = S7CommPlusServer()
    objects = _SessionObjects(containers={0x70000001})
    reply = server._handle_create_object_request(1, _create_request(0x70000099), objects)
    assert decode_uint64_vlq(reply, 10)[0] == _OBJECT_NOT_FOUND
    truncated = _create_request(0x70000001)[:-30]
    reply = server._handle_create_object_request(1, truncated, objects)
    assert decode_uint64_vlq(reply, 10)[0] == _SUBSCRIPTION_REFUSED
    assert not objects.subscriptions


def test_deleting_the_container_deletes_its_subscriptions() -> None:
    server = S7CommPlusServer()
    objects = _SessionObjects(containers={0x7000AAAA})
    server._handle_create_object_request(1, _create_request(0x7000AAAA), objects)
    assert len(objects.subscriptions) == 1
    server._delete_session_object(build_delete_subscription_request(0x7000AAAA, ProtocolVersion.V2), objects)
    assert not objects.subscriptions and not objects.containers


@pytest.mark.parametrize("family", [KeyFamily.S7_1500, KeyFamily.S7_1200], ids=["family-00", "family-01"])
def test_keyed_create_reply_starts_with_the_return_value(family: KeyFamily) -> None:
    """Return value, object ids, then the reply IntegrityId (write id 3 at sequence 4: 7) and four zero bytes."""
    server = S7CommPlusServer(public_key_fingerprint=FINGERPRINTS[family], session_key=SESSION_KEY)
    request = _request(FunctionCode.CREATE_OBJECT, 4, _create_request(0x70000001, 3))
    response, _ = server._process_request(request, 0x70400000)
    assert response is not None
    reply = server._keyed_response(request, response, FunctionCode.CREATE_OBJECT, counter=99)
    object_ids, offset, return_value = parse_create_object_session_id(reply[10:])
    assert return_value == 0 and len(object_ids) == 1
    assert reply[10 + offset :] == b"\x07" + bytes(4)


def test_v2_create_reply_ends_with_the_reply_id() -> None:
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    request = _request(FunctionCode.CREATE_OBJECT, 66, _create_request(0x70000001, 63))
    response, _ = server._process_request(request, 0x70400000)
    assert response is not None
    object_ids, offset, return_value = parse_create_object_session_id(response[10:])
    assert return_value == 0 and len(object_ids) == 1
    assert response[10 + offset :] == bytes(4) + encode_uint32_vlq(129)
