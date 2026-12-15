"""The type info the emulator generates for register_db() blocks, against an S7-1500 capture.

``DB_AllTypes_Std`` (tests/fixtures/s7_1500_db_alltypes_std.py, CPU 1512C-1 PN FW V2.9) is a
standard-access DB with a member of every type register_db() accepts, among others. Its
type-info reply is rebuilt here with the elements the emulator generates for those members
and the captured bytes for the rest (DTL, the time types, Struct and arrays): it must come
out byte for byte as captured. Two things the emulator cannot know are taken from the
capture for that: the members' SymbolCRCs (algorithm unknown; the emulator sends 0) and the
two ULINT attributes 529 and 410 (it sends the block's ``interface_modified_ns``).

The PLC sent its ExploreId (000000c9) and IntegrityId (0c) before the objects; the emulator
sends none of its EXPLORE replies with them, so they are cut from the capture here.
"""

import importlib.util
import struct
from pathlib import Path

import pytest

import s7commplus.typeinfo as ti
from s7commplus.protocol import Ids
from s7commplus.server import (
    _TYPE_INFO_CONTAINER_START,
    DBVariable,
    S7CommPlusServer,
    _type_object,
    _TYPE_NAME_MAP,
    _vartype_element,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "s7_1500_db_alltypes_std.py"
_spec = importlib.util.spec_from_file_location("s7_1500_db_alltypes_std", _FIXTURE)
assert _spec is not None and _spec.loader is not None
alltypes_std = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(alltypes_std)

TYPE_INFO_RID = 0x92000029
# The reply as the emulator sends it: the return value, then the objects.
CAPTURED = alltypes_std.EXPLORE_TYPE_INFO[:1] + alltypes_std.EXPLORE_TYPE_INFO[6:]

# The members of DB_AllTypes_Std whose types register_db() accepts, with those type names.
SUPPORTED = {
    "vBool": "Bool",
    "vByte": "Byte",
    "vWord": "Word",
    "vDWord": "DWord",
    "vLWord": "LWord",
    "vSInt": "SInt",
    "vUSInt": "USInt",
    "vInt": "Int",
    "vUInt": "UInt",
    "vDInt": "DInt",
    "vUDInt": "UDInt",
    "vLInt": "LInt",
    "vULInt": "ULInt",
    "vReal": "Real",
    "vLReal": "LReal",
    "vChar": "Char",
    "vString": "String",
    "vWString": "WString",
}


def _captured_type_object() -> ti.PObject:
    (obj,) = ti.extract_type_info_objects(CAPTURED)
    assert obj.relation_id == TYPE_INFO_RID
    return obj


def _captured_elements() -> list[tuple[str, bytes]]:
    """Each member's name and the bytes of its vartype-list element, as captured."""
    start = CAPTURED.index(bytes([0xAB]) + struct.pack(">H", 228))  # the vartype list
    offset, first, elements = start + 1, True, []
    while True:
        (length,) = struct.unpack_from(">H", CAPTURED, offset)
        offset += 2
        if length == 0:
            break
        end = offset + length
        if first:
            offset, first = offset + 4, False
        while offset < end:
            _, after = ti.parse_vartype_element(CAPTURED, offset)
            elements.append(CAPTURED[offset:after])
            offset = after
    return list(zip(_captured_type_object().varname_list, elements))


def _ulint(obj: ti.PObject, attribute: int) -> int:
    return int.from_bytes(obj.attributes[attribute], "big")


def _variable(name: str, element: bytes) -> DBVariable:
    """The register_db() variable for a captured member, with the captured SymbolCRC."""
    vte, _ = ti.parse_vartype_element(element, 0)
    var = DBVariable(name, _TYPE_NAME_MAP[SUPPORTED[name]], vte.offset_info.nonopt_addr)
    var.symbol_crc = vte.symbol_crc
    return var


def test_every_register_db_type_has_a_captured_member() -> None:
    assert sorted(SUPPORTED.values()) == sorted(set(_TYPE_NAME_MAP))
    assert set(SUPPORTED) <= {name for name, _ in _captured_elements()}


def test_the_generated_elements_are_the_captured_ones() -> None:
    for name, element in _captured_elements():
        if name in SUPPORTED:
            vte, _ = ti.parse_vartype_element(element, 0)
            assert _vartype_element(vte.lid, _variable(name, element)) == element, name


def test_a_bool_at_bit_5_gives_the_element_a_plc_sends() -> None:
    # Read_only.bool5 at 36.5 of a standard DB, captured from an S7-1500 (FW V2.9).
    element = bytes.fromhex("1c00000058369a4c018ac05d24002400")
    lid, symbol_crc = struct.unpack_from("<II", element)
    var = DBVariable("bool5", _TYPE_NAME_MAP["Bool"], 36, 5)
    var.symbol_crc = symbol_crc
    assert _vartype_element(lid, var) == element


def test_the_captured_reply_is_rebuilt_byte_for_byte() -> None:
    """Generated elements for the supported members, captured ones for the rest, in the generated framing."""
    members = []
    for name, element in _captured_elements():
        if name in SUPPORTED:
            vte, _ = ti.parse_vartype_element(element, 0)
            element = _vartype_element(vte.lid, _variable(name, element))
        members.append((name, element))
    obj = _captured_type_object()
    rebuilt = _type_object(TYPE_INFO_RID, members, 976, _ulint(obj, Ids.VARIABLE_TYPE_STRUCT_MODIFICATION_TIME), _ulint(obj, 410))
    assert b"\x00" + _TYPE_INFO_CONTAINER_START + rebuilt + b"\xa2" + bytes(4) == CAPTURED


def test_a_register_db_block_gives_the_captured_first_vartype_block() -> None:
    """The first 14 members (LIDs 9 to 22) are all register_db types: the first block comes out as captured."""
    first = _captured_elements()[:14]
    assert [name for name, _ in first] == list(SUPPORTED)[:14]
    server = S7CommPlusServer()
    db = server.register_db(41, {name: (SUPPORTED[name], _variable(name, element).byte_offset) for name, element in first})
    for name, element in first:
        db.variables[name].symbol_crc = _variable(name, element).symbol_crc
    generated = db.type_info_object()
    assert generated is not None
    block = bytes([0xAB]) + struct.pack(">H", 228) + bytes.fromhex("02000080") + b"".join(element for _, element in first)
    assert block in generated and block in CAPTURED
    assert generated[generated.index(block) + len(block) : generated.index(block) + len(block) + 2] == b"\x00\x00"


def _browse(reply: bytes, name: str, number: int) -> dict[str, ti.VarInfo]:
    root = ti.Node(node_type=ti.NodeType.ROOT, name=name, access_id=0x8A0E0000 | number, relation_id=0x92000000 | number)
    ti.build_tree([root], ti.extract_type_info_objects(reply))
    return {v.name.removeprefix(name + "."): v for v in ti.build_flat_list([root])}


def test_the_generated_reply_round_trips_through_the_parser() -> None:
    server = S7CommPlusServer()
    variables: dict[str, tuple[str, int] | tuple[str, int, int]] = {
        "flag": ("Bool", 0),
        "motor": ("Bool", 0, 5),
        "alarm": ("Bool", 1, 7),
        "count": ("Int", 2),
        "speed": ("Real", 4),
        "big": ("LInt", 8),
        "letter": ("Char", 16),
        "label": ("String", 18),
        "wide": ("WString", 274),
    }
    server.register_db(7, variables)
    reply = server._type_info_container_reply()
    assert reply is not None
    browsed = _browse(reply, "DB7", 7)
    assert {
        name: (ti.Softdatatype(v.softdatatype).name, v.nonopt_address, v.nonopt_bitoffset, v.access_sequence, v.string_length)
        for name, v in browsed.items()
    } == {
        "flag": ("BOOL", 0, 0, "8A0E0007.9", 0),
        "motor": ("BOOL", 0, 5, "8A0E0007.A", 0),
        "alarm": ("BOOL", 1, 7, "8A0E0007.B", 0),
        "count": ("INT", 2, 0, "8A0E0007.C", 0),
        "speed": ("REAL", 4, 0, "8A0E0007.D", 0),
        "big": ("LINT", 8, 0, "8A0E0007.E", 0),
        "letter": ("CHAR", 16, 0, "8A0E0007.F", 0),
        "label": ("STRING", 18, 0, "8A0E0007.10", 254),
        "wide": ("WSTRING", 274, 0, "8A0E0007.11", 254),
    }
    # Standard access: the optimized offsets are the same.
    assert all((v.opt_address, v.opt_bitoffset) == (v.nonopt_address, v.nonopt_bitoffset) for v in browsed.values())
    (obj,) = ti.extract_type_info_objects(reply)
    assert ti.TI_TCOM_SIZE in obj.attributes and int.from_bytes(obj.attributes[ti.TI_TCOM_SIZE], "big") == 786


def test_a_long_member_list_is_split_into_blocks_as_a_plc_splits_it() -> None:
    server = S7CommPlusServer()
    db = server.register_db(3, {f"v{i}": ("Int", 2 * i) for i in range(40)}, size=80)
    obj = db.type_info_object()
    assert obj is not None
    (parsed,) = ti.extract_type_info_objects(b"\x00" + _TYPE_INFO_CONTAINER_START + obj + b"\xa2" + bytes(4))
    assert [e.lid for e in parsed.vartype_list] == list(range(9, 49))
    assert parsed.varname_list == [f"v{i}" for i in range(40)]
    # 14 elements of 16 bytes and the FirstId make 228 bytes; 14 more would make 224.
    lengths = [228, 224, 192]
    offset = obj.index(bytes([0xAB])) + 1
    for length in lengths:
        assert struct.unpack_from(">H", obj, offset)[0] == length
        offset += 2 + length
    assert obj[offset : offset + 2] == b"\x00\x00"


def test_blocks_without_variables_have_no_type_info() -> None:
    server = S7CommPlusServer()
    assert server.register_db(1, {}).type_info_object() is None
    assert server.register_raw_db(2, bytearray(4)).type_info_object() is None
    assert server._type_info_container_reply() is None


@pytest.mark.parametrize(
    "variables, message",
    [
        ({"x": ("Bogus", 0)}, "Unknown type name"),
        ({"x": ("Int", 0, 1)}, "bit offset 1 is not valid for a Int"),
        ({"x": ("Bool", 0, 8)}, "bit offset 8"),
        ({"x": ("Bool", 0, -1)}, "bit offset -1"),
        ({"x": ("Int", 0x10000)}, "byte offset 65536"),
        ({"x" * 256: ("Int", 0)}, "at most 255 bytes"),
        ({"x": ("Bool", 0, 1, 2)}, "expected"),
    ],
)
def test_register_db_refuses_what_the_type_info_cannot_carry(variables: dict[str, tuple[str, int]], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        S7CommPlusServer().register_db(1, variables)
