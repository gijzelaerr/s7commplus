"""browse() and reads and writes by name of register_db() blocks, through the emulator.

The emulator generates the type info of these blocks (see tests/test_register_db_type_info.py
for its layout against an S7-1500 capture). Every session kind is covered: plain V1, V2 over
TLS, and V1 SessionKey sessions with key family 00 (S7-1500) and 01 (S7-1200).
"""

import os
from collections.abc import Generator
from typing import Any

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.client import S7CommPlusClient
from s7commplus.error import S7Error
from s7commplus.protocol import ProtocolVersion
from s7commplus.server import S7CommPlusServer

from .test_emulator_reply_integrity_id import CHALLENGE, FINGERPRINTS, SESSION_KEY
from .test_s7_bool_array_emulator import TYPE_INFO_RID as CAPTURED_RID
from .test_s7_bool_array_emulator import _symbols as captured_symbols
from .test_s7_bool_array_emulator import alltypes_std
from .test_s7_tls import _generate_self_signed_cert

SESSIONS = ["plain", "tls", "family-00", "family-01"]

# DB5: one member of every register_db() type, and Bools on several bits of one byte.
MACHINE: dict[str, tuple[str, int] | tuple[str, int, int]] = {
    "running": ("Bool", 0),
    "door": ("Bool", 0, 3),
    "alarm": ("Bool", 0, 7),
    "mode": ("Byte", 1),
    "status": ("Word", 2),
    "mask": ("DWord", 4),
    "count": ("Int", 8),
    "total": ("DInt", 10),
    "speed": ("Real", 14),
    "precise": ("LReal", 18),
    "small": ("USInt", 26),
    "tiny": ("SInt", 27),
    "unsigned": ("UInt", 28),
    "counter": ("UDInt", 30),
    "huge": ("ULInt", 34),
    "signed": ("LInt", 42),
    "pattern": ("LWord", 50),
    "letter": ("Char", 58),
    "label": ("String", 60),
    "wide": ("WString", 316),
}
MACHINE_SIZE = 828
# Values to write and read back, by name; every variable has one.
VALUES: dict[str, Any] = {
    "running": True,
    "door": True,
    "alarm": True,
    "mode": 0x5A,
    "status": 0xBEEF,
    "mask": 0x12345678,
    "count": -1234,
    "total": -100000,
    "speed": 1.5,
    "precise": 2.25,
    "small": 200,
    "tiny": -100,
    "unsigned": 60000,
    "counter": 4000000000,
    "huge": 2**63 + 5,
    "signed": -(2**40),
    "pattern": 0x0102030405060708,
    "letter": "Q",
    "label": "hello emulator",
    "wide": "wide ünïcode",
}
# DB6: more members than one vartype block holds, read-only.
LOG = {f"sample{i}": ("Int", 2 * i) for i in range(30)}


def _server(kind: str) -> S7CommPlusServer:
    if kind == "plain":
        return S7CommPlusServer()
    if kind == "tls":
        return S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    from s7commplus.v1_session_key.keys import KeyFamily

    family = KeyFamily.S7_1500 if kind == "family-00" else KeyFamily.S7_1200
    return S7CommPlusServer(public_key_fingerprint=FINGERPRINTS[family], session_challenge=CHALLENGE, session_key=SESSION_KEY)


@pytest.fixture(params=SESSIONS)
def session(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Generator[dict[str, Any], None, None]:
    """A running emulator of one session kind with DB5 and DB6, and the keyword arguments to connect to it."""
    kind: str = request.param
    if kind.startswith("family"):
        # The emulator does not own Siemens' private key: fix the negotiated key.
        from s7commplus.v1_session_key import handshake, legitimation

        monkeypatch.setattr(handshake, "authenticate_real_plc", lambda *args: (bytes(180), SESSION_KEY))
        monkeypatch.setattr(legitimation, "solve_legitimate_challenge_real_plc", lambda *args: bytes(248))
    server = _server(kind)
    server.register_db(5, MACHINE, size=MACHINE_SIZE)
    log = server.register_db(6, LOG, size=60, read_only=True)
    log.write(0, bytes(range(60)))
    server.register_raw_db(7, bytearray(8))  # no variables: not browsable
    connect: dict[str, Any] = {}
    cert_files: tuple[str, ...] = ()
    if kind == "tls":
        cert_files = _generate_self_signed_cert()
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert_files[0], tls_key=cert_files[1])
        connect = {"use_tls": True, "tls_ca": cert_files[0]}
    else:
        server.start(host="127.0.0.1", port=0)
    try:
        yield {"kind": kind, "server": server, "connect": connect}
    finally:
        server.stop()
        for path in cert_files:
            os.unlink(path)


def _layout(variables: list[dict[str, Any]], prefix: str) -> dict[str, tuple[str, int, int]]:
    return {
        v["name"].removeprefix(prefix): (v["data_type"], v["nonopt_address"], v["nonopt_bitoffset"])
        for v in variables
        if v["name"].startswith(prefix)
    }


def _expected_layout() -> dict[str, tuple[str, int, int]]:
    return {name: (spec[0].upper(), spec[1], spec[2] if len(spec) == 3 else 0) for name, spec in MACHINE.items()}


def _check_browse(variables: list[dict[str, Any]]) -> None:
    assert _layout(variables, "DB5.") == _expected_layout()
    assert _layout(variables, "DB6.") == {name: ("INT", offset, 0) for name, (_, offset) in LOG.items()}
    assert not [v for v in variables if v["name"].startswith("DB7")]
    access = {v["name"]: v["access_sequence"] for v in variables}
    assert access["DB5.running"] == "8A0E0005.9" and access["DB6.sample29"] == "8A0E0006.26"


def _expected_values(server: S7CommPlusServer) -> None:
    db = server.get_db(5)
    assert db is not None
    raw = bytes(db.data)
    assert raw[0] == 0b1000_1001  # running, door and alarm: bits 0, 3 and 7 only
    assert raw[8:10] == (-1234).to_bytes(2, "big", signed=True)
    assert raw[60:62] == bytes([254, len("hello emulator")])


def test_sync_browse_read_and_write_by_name(session: dict[str, Any]) -> None:
    server: S7CommPlusServer = session["server"]
    with S7CommPlusClient() as client:
        client.connect("127.0.0.1", port=server.port, **session["connect"])
        _check_browse(client.browse())
        assert client.read_values(["DB5.running", "DB5.count", "DB5.label"]) == [False, 0, ""]
        client.write_values({f"DB5.{name}": value for name, value in VALUES.items()})
        assert client.read_values([f"DB5.{name}" for name in VALUES]) == list(VALUES.values())
        _expected_values(server)

        # Each Bool writes its own bit only.
        client.write_value("DB5.door", False)
        db = server.get_db(5)
        assert db is not None and db.data[0] == 0b1000_0001
        assert client.read_value("DB5.alarm") is True

        assert client.read_value("DB6.sample3") == 0x0607
        with pytest.raises(S7Error):
            client.write_value("DB6.sample3", 1)
        assert client.read_value("DB6.sample3") == 0x0607


async def test_async_browse_read_and_write_by_name(session: dict[str, Any]) -> None:
    server: S7CommPlusServer = session["server"]
    async with S7CommPlusAsyncClient() as client:
        await client.connect("127.0.0.1", port=server.port, **session["connect"])
        _check_browse(await client.browse())
        await client.write_values({f"DB5.{name}": value for name, value in VALUES.items()})
        assert await client.read_values([f"DB5.{name}" for name in VALUES]) == list(VALUES.values())
        _expected_values(server)

        await client.write_value("DB5.alarm", False)
        db = server.get_db(5)
        assert db is not None and db.data[0] == 0b0000_1001

        assert await client.read_value("DB6.sample3") == 0x0607
        with pytest.raises(S7Error):
            await client.write_value("DB6.sample3", 1)
        assert await client.read_value("DB6.sample3") == 0x0607


def test_raw_and_tag_access_by_name() -> None:
    """read_tag/write_tag take the raw bytes of a variable, as from a PLC."""
    server = S7CommPlusServer()
    server.register_db(1, {"count": ("Int", 0), "on": ("Bool", 2, 6)}, size=4)
    server.start(port=0)
    try:
        with S7CommPlusClient() as client:
            client.connect("127.0.0.1", port=server.port)
            client.write_tag("DB1.count", b"\x01\x02")
            client.write_tag("DB1.on", b"\x01")
            assert client.read_tag("DB1.count") == b"\x01\x02"
            assert client.read_tag("DB1.on") == b"\x01"
            assert client.db_read(1, 0, 4) == b"\x01\x02\x40\x00"
    finally:
        server.stop()


def test_variables_added_after_registration_are_browsed() -> None:
    server = S7CommPlusServer()
    db = server.register_db(2, {}, size=8)
    server.start(port=0)
    try:
        with S7CommPlusClient() as client:
            client.connect("127.0.0.1", port=server.port)
            assert client.browse() == []
            db.add_variable("late", "DInt", 4)
            client.refresh_tag_catalog()
            client.write_value("DB2.late", 7)
            assert client.read_value("DB2.late") == 7
            assert client.db_read(2, 4, 4) == b"\x00\x00\x00\x07"
    finally:
        server.stop()


def test_register_db_blocks_next_to_a_captured_symbolic_db() -> None:
    """The generated type objects join the captured reply's container; both kinds of DB browse."""
    server = S7CommPlusServer()
    data = bytearray(alltypes_std.RAW_OFFSET) + bytearray(alltypes_std.RAW)
    server.register_symbolic_db(41, data, CAPTURED_RID, alltypes_std.EXPLORE_TYPE_INFO, captured_symbols())
    server.register_db(5, MACHINE, size=MACHINE_SIZE)
    server.start(port=0)
    try:
        with S7CommPlusClient() as client:
            client.connect("127.0.0.1", port=server.port)
            variables = client.browse()
            assert _layout(variables, "DB5.") == _expected_layout()
            assert _layout(variables, "DB41.")["aAfter2d"] == ("INT", 974, 0)
            assert client.read_value("DB41.aAfter2d") == 0x7777
            client.write_value("DB5.count", 99)
            assert client.read_value("DB5.count") == 99
    finally:
        server.stop()


def test_register_db_refuses_a_rid_the_captured_reply_already_holds() -> None:
    server = S7CommPlusServer()
    server.register_symbolic_db(1, bytearray(4), CAPTURED_RID, alltypes_std.EXPLORE_TYPE_INFO, {})
    with pytest.raises(ValueError, match="already holds type object 0x92000029"):
        server.register_db(41, {"x": ("Int", 0)})
    assert server.register_db(41, {}).type_info_object() is None  # no variables, no type info, no clash


def test_a_dtl_is_not_a_register_db_type() -> None:
    with pytest.raises(ValueError, match="Unknown type name: 'DTL'"):
        S7CommPlusServer().register_db(1, {"stamp": ("DTL", 0)})


def test_strings_are_read_as_arrays_as_a_plc_sends_them() -> None:
    """A CPU 1512SP F-1 PN FW V1.8.4 answered STRING and WSTRING reads with USINT and UINT arrays
    of [max length, length, characters...] (s7commplus-lean Tests.lean, testArrayFlag80; it also set
    flag 0x80, which the emulator leaves out as it does on every value)."""
    server = S7CommPlusServer()
    db = server.register_db(1, {"label": ("String", 0), "wide": ("WString", 256)}, size=768)
    db.write(0, bytes([254, 7]) + b"scratch")
    db.write(256, bytes.fromhex("00fe0007") + "scratch".encode("utf-16-be"))
    assert db.read_symbol((9,)) == bytes.fromhex("100282 00") + bytes(db.data[0:256])
    assert db.read_symbol((10,)) == bytes.fromhex("100382 00") + bytes(db.data[256:768])
