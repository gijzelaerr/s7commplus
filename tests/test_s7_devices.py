"""Order-number (MLFB) to device-name mapping."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from s7commplus.devices import DEVICE_NAMES, device_family, device_name
from s7commplus.legitimation import decide_legitimation_mode
from s7commplus.protocol import LegitimationType

# TIA Portal V21.1's CPU catalog: order number;name;firmware versions;family.
# See tests/fixtures/tia_catalog/README.md for where it comes from.
_CATALOG = Path(__file__).parent / "fixtures" / "tia_catalog" / "TIA_V21.1_CPU_Catalog.csv"


def _catalog_rows() -> list[list[str]]:
    with _CATALOG.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle, delimiter=";"))
    assert rows[0] == ["Bestellnummer", "SPS-Bezeichnung", "Firmware", "CPU-Familie"]
    return rows[1:]


class TestTiaCatalog:
    def test_every_catalog_cpu_is_in_the_table(self) -> None:
        rows = _catalog_rows()
        assert len(rows) == 343
        for order_number, name, _firmware, _family in rows:
            assert DEVICE_NAMES.get(order_number) == name, order_number

    def test_every_catalog_cpu_classifies(self) -> None:
        expected = {
            "SIMATIC S7-1200": {"s7-1200"},
            "SIMATIC S7-1200 G2": {"s7-1200"},
            "SIMATIC S7-1500": {"s7-1500"},
            "SIMATIC ET200pro CPU": {"s7-1500"},
            "SIMATIC Drive Controller": {"s7-1500"},
            "SIMATIC ET200SP CPU": {"s7-1500-sp"},
            "SIMATIC S7-1500 Software Controller": {"s7-1500-sp"},
        }
        for order_number, _name, _firmware, family in _catalog_rows():
            assert device_family(order_number) in expected[family], order_number

    def test_g2_cpus_take_the_new_legitimation_at_every_firmware(self) -> None:
        # Only the G2 CPUs, and every one of them, take the new exchange at every
        # firmware the catalog lists for them (V1.0, V4.0 to V4.2).
        for order_number, _name, firmware, family in _catalog_rows():
            if not family.startswith("SIMATIC S7-1200"):
                continue
            for version in firmware.split("|"):
                mode = decide_legitimation_mode(f"1;{order_number};{version}")
                if family == "SIMATIC S7-1200 G2":
                    assert mode is LegitimationType.NEW, (order_number, version)
                else:
                    major, minor = (int(part) for part in version[1:].split("."))
                    assert (mode is LegitimationType.NEW) == ((major, minor) >= (4, 7)), (order_number, version)


class TestDeviceName:
    def test_known_order_numbers(self) -> None:
        # The exact controllers from the open issues.
        assert device_name("6ES7 512-1DK01-0AB0") == "CPU 1512SP-1 PN"  # issue #12
        assert device_name("6ES7 215-1AG40-0XB0") == "CPU 1215C DC/DC/DC"  # issues #44/#70
        assert device_name("6ES7 212-1AE40-0XB0") == "CPU 1212C DC/DC/DC"  # issue #10
        assert device_name("6ES7 515-2AM00-0AB0") == "CPU 1515-2 PN"  # issue #34 family
        assert device_name("6ES7 841-0CC05-0YA5") == "CPU 841 (PLCSIM)"
        assert device_name("6ES7 512-1SM03-0AB0") == "CPU 1512SP F-1 PN"  # FW V4.1, reported by a live PLC

    def test_accepts_a_full_paom_string(self) -> None:
        # The middle field of a ServerSessionVersion PAOM string resolves.
        assert device_name("1;6ES7 215-1AG40-0XB0;V4.2") == "CPU 1215C DC/DC/DC"
        assert device_name("1;6ES7 215-1AG40-0XB0 ;V4.2") == "CPU 1215C DC/DC/DC"

    def test_whitespace_is_tolerated(self) -> None:
        assert device_name("  6ES7 215-1AG40-0XB0  ") == "CPU 1215C DC/DC/DC"

    def test_unknown_returns_none(self) -> None:
        assert device_name("6ES7 999-9ZZ99-0AB0") is None
        assert device_name("") is None
        assert device_name("garbage") is None

    def test_table_shape(self) -> None:
        assert len(DEVICE_NAMES) >= 100
        # Order numbers follow the 6ES7/6AG1 MLFB shape; every entry maps to a name.
        for order_number, name in DEVICE_NAMES.items():
            assert order_number.startswith(("6ES7", "6AG1", "6AG2")), order_number
            assert " " not in name or "CPU" in name or "SIPLUS" in name, name


class TestDeviceFamily:
    @pytest.mark.parametrize(
        ("order_number", "expected"),
        [
            ("6ES7 215-1AG40-0XB0", "s7-1200"),
            ("6ES7 212-1AE40-0XB0", "s7-1200"),
            ("6ES7 511-1AK00-0AB0", "s7-1500"),
            ("6ES7 515-2AM00-0AB0", "s7-1500"),
            ("6ES7 512-1DK01-0AB0", "s7-1500-sp"),
            ("6ES7 512-1SM03-0AB0", "s7-1500-sp"),
            ("6ES7 672-7AC00-0YA0", "s7-1500-sp"),
            ("6ES7 841-0CC05-0YA5", "plcsim"),
            ("6ES7 SIM-01500-VPLC", "plcsim"),
        ],
    )
    def test_classification(self, order_number: str, expected: str) -> None:
        assert device_family(order_number) == expected

    def test_unknown_returns_none(self) -> None:
        assert device_family("garbage") is None

    def test_every_table_entry_classifies(self) -> None:
        # The table is trimmed to S7-1200/1500-class controllers, so every
        # entry must classify into one of the supported families.
        families = set()
        for order_number in DEVICE_NAMES:
            family = device_family(order_number)
            assert family is not None, f"{order_number} does not classify"
            families.add(family)
        assert families <= {"s7-1200", "s7-1500", "s7-1500-sp", "plcsim", "et200"}


class TestErrorSourceConstants:
    def test_values(self) -> None:
        from s7commplus.protocol import ErrorSource

        assert ErrorSource.OBJECT_MANAGEMENT_SYSTEM == 0
        assert ErrorSource.OPERATING_STATE_CONTROL == 1
        assert ErrorSource.LOAD_MEMORY_CONTROL == 3
        assert ErrorSource.WORKING_MEMORY_CONTROL == 4
        assert ErrorSource.ALARMING_SYSTEM == 8
        assert ErrorSource.COMMUNICATION_SYSTEM == 33
        assert ErrorSource.EXECUTION_LEVEL_SYSTEM == 64

    def test_members_are_unique(self) -> None:
        from s7commplus.protocol import ErrorSource

        values = [int(member) for member in ErrorSource]
        assert len(values) == len(set(values))


def test_parse_device_string() -> None:
    from s7commplus.devices import parse_device_string

    info = parse_device_string("1;6ES7 215-1AG40-0XB0 ;V4.2")
    assert info is not None
    assert (info.order_number, info.firmware, info.family) == ("6ES7 215-1AG40-0XB0", "V4.2", "s7-1200")
    assert info.name == "CPU 1215C DC/DC/DC"
    unknown = parse_device_string("1;6ES7 999-9XX99-9XX9;V9.9")
    assert unknown is not None and unknown.name is None and unknown.family is None
    assert parse_device_string("garbage") is None
    assert parse_device_string("1;;V1.0") is None


def test_session_device_info_and_key() -> None:
    from s7commplus.async_connection import S7CommPlusAsyncConnection
    from s7commplus.connection import S7CommPlusConnection

    device = b"1;6ES7 512-1SK01-0AB0;V1.8"
    version = bytes.fromhex("170000013a823f0015") + bytes([len(device)]) + device + b"\x00"
    for connection in (S7CommPlusConnection("plc"), S7CommPlusAsyncConnection()):
        assert connection.device_info is None and connection.session_key_fingerprint is None
        connection._server_session_version = version
        assert connection.device_info is not None
        assert connection.device_info.order_number == "6ES7 512-1SK01-0AB0"
        connection._session_key = bytes(24)
        connection._session_key_fingerprint_override = "00:181B7B0847D11694"
        assert connection.session_key_fingerprint == "00:181B7B0847D11694"
