import importlib.util
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from s7commplus.client import S7CommPlusClient
from s7commplus.error import S7WriteError
from s7commplus.protocol import DataType, Ids
from s7commplus.server import DataBlock, S7CommPlusServer

_FIXTURE = Path(__file__).parent / "fixtures" / "s7_1500_db_alltypes_std.py"
_spec = importlib.util.spec_from_file_location("s7_1500_db_alltypes_std", _FIXTURE)
assert _spec is not None and _spec.loader is not None
alltypes_std = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(alltypes_std)

BLOB = int(Ids.LID_OMS_STB_CLASSIC_BLOB)
SYMBOLIC_DB = 41
TYPE_INFO_RID = 0x92000029


@pytest.fixture()
def server() -> Iterator[S7CommPlusServer]:
    srv = S7CommPlusServer()
    srv.register_raw_db(1, bytearray(range(0x10, 0x20)), read_only=True)
    srv.register_raw_db(2, bytearray(range(0x20, 0x30)))
    srv.register_db(3, {"level": ("Int", 0)}, size=4, read_only=True)
    srv.start(port=0)
    time.sleep(0.1)
    yield srv
    srv.stop()


def _data(server: S7CommPlusServer, number: int) -> bytes:
    db = server.get_db(number)
    assert db is not None
    return bytes(db.data)


def test_a_write_to_a_read_only_block_is_refused_and_writes_nothing(server: S7CommPlusServer) -> None:
    before = _data(server, 1)
    with S7CommPlusClient() as client:
        client.connect("127.0.0.1", port=server.port)
        with pytest.raises(RuntimeError, match="Write failed"):
            client.db_write(1, 2, b"\xaa\xbb")
        with pytest.raises(RuntimeError, match="Write failed"):
            client.write_symbolic(Ids.DB_ACCESS_AREA_BASE + 1, [BLOB, 2, 2], b"\xaa\xbb")
        with pytest.raises(RuntimeError, match="Write failed"):
            client.db_write(3, 0, b"\x00\x07")
        assert client.db_read(1, 2, 2) == bytes.fromhex("1213")
    assert _data(server, 1) == before
    assert _data(server, 3) == bytes(4)


def test_a_multi_write_refuses_only_the_read_only_item(server: S7CommPlusServer) -> None:
    with S7CommPlusClient() as client:
        client.connect("127.0.0.1", port=server.port)
        with pytest.raises(S7WriteError) as refused:
            client.db_write_multi([(1, 0, b"\xaa", DataType.BLOB), (2, 0, b"\xbb", DataType.BLOB)])
    assert list(refused.value.item_errors) == [1]
    assert _data(server, 1)[0] == 0x10
    assert _data(server, 2)[0] == 0xBB


def test_the_server_side_program_can_still_write_a_read_only_block() -> None:
    srv = S7CommPlusServer()
    db = srv.register_raw_db(1, bytearray(4), read_only=True)
    db.write(0, b"\x01\x02")
    assert bytes(db.data) == b"\x01\x02\x00\x00"


def test_blocks_are_writable_unless_registered_read_only() -> None:
    srv = S7CommPlusServer()
    assert not srv.register_raw_db(1, bytearray(4)).read_only
    assert not srv.register_db(2, {}).read_only
    assert DataBlock(3).read_only is False


def _symbols() -> dict[tuple[int, ...], tuple[str, int, int]]:
    symbols = {}
    for name in ("aAfter2d",):
        offset, _, access = alltypes_std.TIA[name]
        byte, bit = (int(part) for part in offset.split("."))
        symbols[tuple(int(part, 16) for part in access.split("."))] = ("Int", byte, bit)
    return symbols


def test_a_symbolic_write_to_a_read_only_block_is_refused() -> None:
    srv = S7CommPlusServer()
    data = bytearray(alltypes_std.RAW_OFFSET) + bytearray(alltypes_std.RAW)
    srv.register_symbolic_db(SYMBOLIC_DB, data, TYPE_INFO_RID, alltypes_std.EXPLORE_TYPE_INFO, _symbols(), read_only=True)
    srv.start(port=0)
    try:
        before = bytes(data)
        with S7CommPlusClient() as client:
            client.connect("127.0.0.1", port=srv.port)
            assert client.read_value(f"DB{SYMBOLIC_DB}.aAfter2d") == 0x7777
            with pytest.raises(RuntimeError):
                client.write_value(f"DB{SYMBOLIC_DB}.aAfter2d", 1)
        assert bytes(data) == before
    finally:
        srv.stop()
