"""block_properties(): decoding an EXPLORE of a data block, and both clients against the emulator."""

from __future__ import annotations

import datetime
import logging
import os
import struct
from collections.abc import Generator
from typing import Any
from unittest.mock import patch

import pytest

from s7commplus import AsyncClient, BlockProperties, Client, S7ReturnValueError, Server
from s7commplus.blob_decompressor import compress_blob
from s7commplus.block_properties import BLOCK_PROPERTY_ATTRIBUTES, language_tag, parse_block_properties
from s7commplus.client import _build_explore_request
from s7commplus.codec import decode_pvalue_sparse_array, encode_pvalue_blob, encode_pvalue_sparse_wstrings
from s7commplus.protocol import DataType, ElementID, Ids, ProtocolVersion
from s7commplus.vlq import encode_uint32_vlq
from s7commplus.zlib_dicts import ZLIB_DICT_IDENTITIES
from tests.test_s7_tls import _generate_self_signed_cert

UTC = datetime.timezone.utc
DB40 = 0x8A0E0028

# Attribute values as one of the two S7-1500 (FW V2.9 or FW V3.0) sent them for DB40, [flags][datatype][value].
CODE_MODIFIED = bytes.fromhex("00058cbbc2fb9ec78bb1e4")  # ULInt VLQ
LOAD_MEMORY = bytes.fromhex("0004ad36")  # UDInt VLQ, 5814 bytes
LAST_LOADED = bytes.fromhex("001018ee1a24ae389bc4")  # Timestamp
NUMBER = bytes.fromhex("00030028")  # UInt, DB40
# The title as the PLC sent it, keys 1032 and 1034 (de-DE and en-US plus one). Reconstructed: the
# capture was quoted up to the second element; the closing key 0 is where the codec ends a sparse array.
TITLE = (
    bytes.fromhex("4015")
    + bytes.fromhex("8808")
    + bytes([28])
    + b"GT_Array_Opt - Title [de-DE]"
    + bytes.fromhex("880a")
    + bytes([28])
    + b"GT_Array_Opt - Title [en-US]"
    + b"\x00"
)

IDENT_ES = (
    '<IdentES version="1.0"><CoreSubtype>DB</CoreSubtype><ObjectTypeInfo>DataBlockData</ObjectTypeInfo>'
    "<CompileTime>639004000000000000</CompileTime><OnlySymbolicAccess>True</OnlySymbolicAccess>"
    '<HeaderData Author="Tester" Family="Recipes" Name="RCP_01" Version="0.3" /><IsSystem>false</IsSystem></IdentES>'
)


def _ident_es_blob(xml: str = IDENT_ES) -> bytes:
    """Attribute 2449 in the shape the PLC sent it: a BLOB of a 4-byte version, then the preset-dictionary stream.

    Reconstructed: the capture was quoted only up to the zlib header, so the stream is compressed here.
    """
    return encode_pvalue_blob(bytes.fromhex("98000002") + compress_blob(xml, ZLIB_DICT_IDENTITIES[0x5814B03B]))


def _attribute(attribute: int, value: bytes) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + value


def _reply(*attributes: bytes, rid: int = DB40, preamble: bytes = b"") -> bytes:
    """An EXPLORE reply holding one object `rid` with `attributes`, ending as the PLC ends it."""
    obj = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(Ids.DB_CLASS_RID) + b"\x00\x00"
    return b"\x00" + preamble + obj + b"".join(attributes) + bytes([ElementID.TERMINATING_OBJECT]) + struct.pack(">I", 0)


FULL_REPLY = _reply(
    _attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, bytes([0x00, DataType.WSTRING, 12]) + b"GT_Array_Opt"),
    _attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER),
    _attribute(Ids.BLOCK_BLOCK_LANGUAGE, bytes.fromhex("00030005")),
    _attribute(Ids.BLOCK_LOAD_MEMORY, LOAD_MEMORY),
    _attribute(Ids.BLOCK_WORK_MEMORY, bytes.fromhex("0004827c")),  # 380
    _attribute(Ids.BLOCK_CODE_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_INTERFACE_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_DATA_MODIFIED, CODE_MODIFIED),
    _attribute(Ids.BLOCK_LAST_LOADED, LAST_LOADED),
    _attribute(8201, bytes.fromhex("001018ee1a24b4300000")),  # unknown, not decoded
    _attribute(Ids.AS_OBJECT_ES_TITLE, TITLE),
    _attribute(Ids.AS_OBJECT_ES_COMMENT, encode_pvalue_sparse_wstrings({1034: "Comment"})),
    _attribute(Ids.BLOCK_IDENT_ES, _ident_es_blob()),
)


class TestDecoding:
    def test_every_field(self) -> None:
        props = parse_block_properties(FULL_REPLY, DB40)

        assert props.name == "GT_Array_Opt"
        assert props.number == 40
        assert props.language == 5
        assert props.language_name == "DB"
        assert props.load_memory == 5814
        assert props.work_memory == 380
        assert props.block_modified_ns == 1796399362453385700
        assert props.block_modified == datetime.datetime(2026, 12, 4, 15, 49, 22, 453385, tzinfo=UTC)
        assert props.interface_modified == props.data_modified == props.block_modified
        assert props.last_loaded_ns == 0x18EE1A24AE389BC4
        assert props.last_loaded == datetime.datetime(2026, 12, 4, 16, 34, 6, 211496, tzinfo=UTC)
        assert props.title == {"de-DE": "GT_Array_Opt - Title [de-DE]", "en-US": "GT_Array_Opt - Title [en-US]"}
        assert props.comment == {"en-US": "Comment"}
        assert (props.author, props.family, props.user_defined_id, props.version) == ("Tester", "Recipes", "RCP_01", "0.3")

    def test_title_keys_are_lcid_plus_one(self) -> None:
        elements, consumed = decode_pvalue_sparse_array(TITLE, 0)
        assert [key for key, _ in elements] == [1032, 1034]
        assert consumed == len(TITLE)

    def test_absent_attributes_are_none(self) -> None:
        props = parse_block_properties(_reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER)), DB40)

        assert props == BlockProperties(number=40)
        assert props.language_name is None

    def test_an_attribute_of_an_unexpected_type_is_none(self) -> None:
        reply = _reply(
            _attribute(Ids.BLOCK_BLOCK_NUMBER, bytes([0x00, DataType.REAL]) + bytes(4)),
            _attribute(Ids.BLOCK_LAST_LOADED, bytes([0x00, DataType.UDINT, 5])),
            _attribute(Ids.AS_OBJECT_ES_TITLE, bytes([0x00, DataType.WSTRING, 1]) + b"x"),
            _attribute(Ids.BLOCK_IDENT_ES, encode_pvalue_blob(b"not a stream")),
        )

        assert parse_block_properties(reply, DB40) == BlockProperties()

    def test_header_without_fields(self) -> None:
        reply = _reply(
            _attribute(Ids.BLOCK_IDENT_ES, _ident_es_blob('<IdentES version="1.0"><HeaderData Version="0.1" /></IdentES>'))
        )

        props = parse_block_properties(reply, DB40)
        assert (props.author, props.family, props.user_defined_id, props.version) == (None, None, None, "0.1")

    def test_only_the_explored_object_counts(self) -> None:
        child = (
            bytes([ElementID.START_OF_OBJECT])
            + struct.pack(">I", 0x12345678)
            + b"\x01\x00\x00"
            + _attribute(Ids.BLOCK_BLOCK_NUMBER, bytes.fromhex("00030063"))
            + bytes([ElementID.TERMINATING_OBJECT])
        )
        # an 0xA1 byte in the preamble is not the start of the object
        reply = _reply(child, _attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), preamble=b"\xa1\x00")

        assert parse_block_properties(reply, DB40).number == 40

    def test_no_such_object(self) -> None:
        with pytest.raises(ValueError, match="no object 0x8A0E0001"):
            parse_block_properties(FULL_REPLY, 0x8A0E0001)

    @pytest.mark.parametrize("cut", [1, 6, 9, 40, len(FULL_REPLY) - 6])
    def test_truncated(self, cut: int) -> None:
        with pytest.raises(ValueError):
            parse_block_properties(FULL_REPLY[:cut], DB40)

    def test_a_value_the_codec_cannot_read_keeps_what_came_before(self, caplog: pytest.LogCaptureFixture) -> None:
        reply = _reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), _attribute(Ids.BLOCK_LOAD_MEMORY, b"\x00\xee\x00"))

        with caplog.at_level(logging.WARNING):
            assert parse_block_properties(reply, DB40) == BlockProperties(number=40)
        assert "partial" in caplog.text

    def test_an_unreadable_object_inside_keeps_what_came_before(self, caplog: pytest.LogCaptureFixture) -> None:
        child = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x12345678) + b"\x01\x00\x00" + _attribute(1, b"\x00\xee")
        reply = _reply(_attribute(Ids.BLOCK_BLOCK_NUMBER, NUMBER), child, _attribute(Ids.BLOCK_LOAD_MEMORY, LOAD_MEMORY))

        with caplog.at_level(logging.WARNING):
            assert parse_block_properties(reply, DB40) == BlockProperties(number=40)
        assert "object inside it is unreadable" in caplog.text

    def test_language_tags(self) -> None:
        assert language_tag(1033) == "en-US"
        assert language_tag(1031) == "de-DE"
        assert language_tag(1081) == "1081"


def test_request_layout() -> None:
    # ExploreId, request id 0, recursive, flag, no parents, no filter, 12 attribute ids, trailer
    assert _build_explore_request(DB40, list(BLOCK_PROPERTY_ATTRIBUTES)).hex() == (
        "8a0e002800010100000c81699359935b931693139315936f9361bf03a13fa14093110000000000"
    )


def test_sparse_wstrings_round_trip() -> None:
    encoded = encode_pvalue_sparse_wstrings({1032: "Titel", 1034: "Title"})

    assert encoded == bytes.fromhex("4015880805") + b"Titel" + bytes.fromhex("880a05") + b"Title" + b"\x00"
    assert decode_pvalue_sparse_array(encoded, 0) == ([(1032, b"Titel"), (1034, b"Title")], len(encoded))
    with pytest.raises(ValueError, match="cannot be 0"):
        encode_pvalue_sparse_wstrings({0: "x"})


# --- Both clients against the emulator ---------------------------------------------------------

EXPECTED = BlockProperties(
    name="Recipe",
    number=3,
    language=5,
    load_memory=5814,
    work_memory=64,
    block_modified=datetime.datetime(2026, 12, 4, 15, 49, 22, 453385, tzinfo=UTC),
    interface_modified=datetime.datetime(2026, 1, 1, tzinfo=UTC),
    data_modified=datetime.datetime(2026, 1, 1, tzinfo=UTC),
    last_loaded=datetime.datetime(2026, 12, 4, 16, 34, 6, 211496, tzinfo=UTC),
    title={"en-US": "Recipe data", "de-DE": "Rezeptdaten"},
    comment={"en-US": "Ä comment"},
    author="Tester",
    family="Recipes",
    user_defined_id="RCP_01",
    version="0.3",
    block_modified_ns=1796399362453385700,
    interface_modified_ns=1_767_225_600 * 10**9,
    data_modified_ns=1_767_225_600 * 10**9,
    last_loaded_ns=0x18EE1A24AE389BC4,
)


@pytest.fixture(params=["v1", "v2-tls"])
def server(request: pytest.FixtureRequest) -> Generator[tuple[Server, dict[str, Any]], None, None]:
    """The emulator with a DB3 whose properties are set, and the keyword arguments to connect to it."""
    tls = request.param == "v2-tls"
    srv = Server(protocol_version=ProtocolVersion.V2 if tls else ProtocolVersion.V1)
    srv.register_raw_db(1, bytearray(16))
    db = srv.register_raw_db(3, bytearray(64))
    db.name = "Recipe"
    db.load_memory = 5814
    db.code_modified_ns = 1796399362453385700
    db.last_loaded_ns = 0x18EE1A24AE389BC4
    db.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
    db.comments = {1033: "Ä comment"}
    db.ident_es = IDENT_ES
    if tls:
        cert_path, key_path = _generate_self_signed_cert()
        srv.start(port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
        options: dict[str, Any] = {"port": srv.port, "use_tls": True, "tls_ca": cert_path}
    else:
        srv.start(port=0)
        options = {"port": srv.port}
    yield srv, options
    srv.stop()
    if tls:
        os.unlink(cert_path)
        os.unlink(key_path)


def test_sync_by_name_and_number(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        assert client.block_properties("Recipe") == EXPECTED
        assert client.block_properties(3) == EXPECTED
        default = client.block_properties("DB1")
    assert (default.name, default.number, default.work_memory, default.load_memory) == ("DB1", 1, 16, 16 + 4096)
    assert default.title == default.comment == {}
    assert (default.author, default.version) == (None, "0.1")


async def test_async_by_name_and_number(server: tuple[Server, dict[str, Any]]) -> None:
    async with AsyncClient() as client:
        await client.connect("127.0.0.1", **server[1])
        assert await client.block_properties("Recipe") == EXPECTED
        assert await client.block_properties(3) == EXPECTED


def test_sync_sends_one_explore_for_a_number(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        connection = client._connection
        with patch.object(connection, "send_request", wraps=connection.send_request) as send_request:
            client.block_properties(3)
    assert send_request.call_count == 1
    assert send_request.call_args.args[1] == _build_explore_request(0x8A0E0003, list(BLOCK_PROPERTY_ATTRIBUTES))


def test_sync_errors(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        with pytest.raises(S7ReturnValueError):
            client.block_properties(9)
        with pytest.raises(KeyError, match="No data block named 'Missing'"):
            client.block_properties("Missing")
        with pytest.raises(ValueError, match="not 1 to 65535"):
            client.block_properties(0)
        with pytest.raises(TypeError):
            client.block_properties(True)


async def test_async_errors(server: tuple[Server, dict[str, Any]]) -> None:
    async with AsyncClient() as client:
        await client.connect("127.0.0.1", **server[1])
        with pytest.raises(S7ReturnValueError):
            await client.block_properties(9)
        with pytest.raises(KeyError, match="No data block named 'Missing'"):
            await client.block_properties("Missing")
        with pytest.raises(ValueError, match="not 1 to 65535"):
            await client.block_properties(70000)


def test_the_emulator_sends_only_the_attributes_asked_for(server: tuple[Server, dict[str, Any]]) -> None:
    with Client() as client:
        client.connect("127.0.0.1", **server[1])
        reply = client.explore(0x8A0E0003, [Ids.BLOCK_BLOCK_NUMBER])
        everything = client.explore(0x8A0E0003)
    assert parse_block_properties(reply, 0x8A0E0003) == BlockProperties(number=3)
    assert parse_block_properties(everything, 0x8A0E0003) == EXPECTED
    # the unknown timestamp 8201 comes only with every attribute
    assert bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(8201) in everything
    assert bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(8201) not in reply
