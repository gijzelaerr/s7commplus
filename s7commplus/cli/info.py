"""``s7commplus info``: what the PLC reports about itself and the session."""

from __future__ import annotations

import argparse
from typing import Any

from ..protocol import AccessLevel
from ._common import EXIT_OK, Subparsers, add_command, add_connection_options, open_client, print_json


def register(subparsers: Subparsers) -> None:
    """Add the ``info`` command."""
    parser = add_command(
        subparsers, "info", "show the PLC's model, serial number, firmware, plant designation, state and session"
    )
    add_connection_options(parser)
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.set_defaults(handler=run)


def _protection(level: int | None) -> str | None:
    if level is None:
        return None
    try:
        return f"{AccessLevel(level).name} ({level})"
    except ValueError:
        return str(level)


def run(args: argparse.Namespace) -> int:
    """Print the device, CPU state and session details the connection already knows."""
    with open_client(args) as client:
        device = client.device_info
        oms = client.session_oms_version
        fingerprint = client.peer_certificate_fingerprint()
        ident = client.read_identification()
        info: dict[str, Any] = {
            "module": device.name if device else None,
            "module_name": ident.module_name,
            "order_number": ident.order_number or (device.order_number if device else None),
            "firmware": ident.firmware or (device.firmware if device else None),
            "hardware_revision": ident.hardware_revision,
            "serial_number": ident.serial_number,
            "plant_designation": ident.plant_designation,
            "location": ident.location,
            "installation_date": ident.installation_date,
            "additional_information": ident.additional_information,
            "family": device.family if device else None,
            "device_string": device.device_string if device else None,
            "cpu_state": client.get_cpu_state(),
            "protocol_version": client.protocol_version,
            "tls": client.tls_active,
            "tls_certificate_sha256": fingerprint.hex() if fingerprint else None,
            "session_key": client.session_key_fingerprint,
            "protection_level": _protection(client.protection_level),
            "oms_session_version": oms[0] if oms else None,
            "project_oms_version": oms[1] if oms else None,
        }
    if args.json:
        print_json(info)
        return EXIT_OK
    labels = {
        "module": "Module",
        "module_name": "Name",
        "order_number": "Article number",
        "firmware": "Firmware",
        "hardware_revision": "Hardware revision",
        "serial_number": "Serial number",
        "plant_designation": "Plant designation",
        "location": "Location",
        "installation_date": "Installation date",
        "additional_information": "Additional information",
        "family": "Family",
        "cpu_state": "CPU state",
        "protocol_version": "Protocol version",
        "tls": "TLS",
        "tls_certificate_sha256": "Certificate SHA-256",
        "session_key": "SessionKey",
        "protection_level": "Protection level",
        "oms_session_version": "OMS session version",
        "project_oms_version": "Project OMS version",
    }
    width = max(len(label) for label in labels.values())
    for key, label in labels.items():
        value = info[key]
        if value is None:
            continue
        if isinstance(value, bool):
            value = "yes" if value else "no"
        print(f"{label + ':':<{width + 1}} {value}")
    return EXIT_OK
