"""S7CommPlus PLC password authentication (legitimation).

Supports two authentication modes:
- Legacy: SHA-1 password hash XORed with challenge (older firmware)
- New: AES-256-CBC encrypted credentials with TLS-derived key (newer firmware)

Firmware version determines which mode is used:
- S7-1500: FW >= 3.1 = new, FW 2.9-3.0 = legacy
- S7-1200: FW >= 4.7 = new, FW 4.3-4.6 = legacy
- SINUMERIK ONE ("6FC5 5..." or "6FC5 317..."): as S7-1500 (not confirmed on a device)
- S7-PLCSIM Advanced reports its own version, not the project CPU's
  ("1;6ES7 SIM-01500-APLC;S4.1" on V8.0), so it uses new

Note: The "new" mode requires the ``cryptography`` package for AES-256-CBC.
Install with ``pip install cryptography``. The legacy mode uses only stdlib.
"""

import hashlib
import logging
import re
import struct
from typing import Iterator, NamedTuple, Optional

from .codec import encode_pvalue_blob
from .protocol import DataType, Ids, LegitimationType
from .vlq import decode_uint32_vlq, encode_uint32_vlq

logger = logging.getLogger(__name__)


# Every position where a model number starts: a 1 or 7, optional whitespace, then
# three digits. The lookahead keeps overlapping candidates ("1712" holds "171"
# and "712"), so the last one found is the one the reference's greedy `[^;]*` picks.
_MODEL_NUMBER = re.compile(r"(?=[17]\s*(\d{3}))")
# A SINUMERIK ONE order number. Its model number follows "6FC5", so _MODEL_NUMBER
# does not find it. Two forms are read, both for an NCU with an S7-1500 PLC:
# - 5xx: "6FC5 518-4FP00-5AB1" is what the one device seen sent (#266).
# - 317: TIA Portal's catalog gives every SINUMERIK ONE NCU (1740, 1750, 1760 and
#   their .2 versions) and the PPU 1740 a "6FC5 317-..." order number (#266). No
#   device has been seen sending it.
# Other 6FC5 numbers are not read: the 840D sl NCUs ("6FC5 371-...") have an
# S7-300 PLC and do not speak S7CommPlus.
_SINUMERIK_MODEL_NUMBER = re.compile(r"6FC5\s*(?:5\d{2}|317)", re.IGNORECASE)
# A SIPLUS RAIL order number ("6AG2 214-1AH50-4XB0"). Its model number follows
# "6AG2", so _MODEL_NUMBER, which needs a 1 or 7 in front, does not find it; the
# reference reads no device string with one. TIA Portal V21.1's catalog lists S7-1200,
# S7-1200 G2, S7-1500 and ET 200SP CPUs with one (tests/fixtures/tia_catalog/). No
# device has been seen sending it.
_SIPLUS_RAIL_MODEL_NUMBER = re.compile(r"\s*6[Aa][Gg]2\s*([25])\d{2}")
# An S7-1200 G2 order number. The G2 CPUs are the S7-1200 numbers (21x) whose
# second group has a 5 in its fourth place: "6ES7 214-1AH50-0XB0", "6ES7 216-1AL51-0XB0",
# "6AG1 214-1AF50-2XB0". In TIA Portal V21.1's catalog this tells every G2 CPU from
# every other S7-1200 (30, 31 and 40 there), checked by tests/test_s7_v2.py. The
# reference looks for "50-0XB0" instead, which misses the 1216C and 1217C G2
# ("51-0XB0") and every SIPLUS G2 ("-2XB0", "-4XB0", "-7XB0"). Letters are matched in
# either case without re.IGNORECASE, which would also let [A-Z] match "ſ" and the Kelvin sign.
_S7_1200_G2_ORDER_NUMBER = re.compile(r"\s*6(?:[Ee][Ss]7|[Aa][Gg]\d)\s*21\d-\d[A-Za-z]{2}5\d-")
# The minor version is bounded so that int() never sees an arbitrarily long digit
# string from the PLC (Python refuses more than 4300 digits with a ValueError).
_FIRMWARE = re.compile(r"[VS](\d{1,2})\.(\d{1,4})", re.IGNORECASE)


def _parse_paom_string(version_string: str) -> Optional[tuple[str, int]]:
    """Read the device series and firmware number out of a ServerSessionVersion PAOM string.

    A PAOM string is `<paom id>;<order number>;<firmware>`. Only the leading digit
    of the model number selects the series, and the firmware is compared as
    `major * 100 + minor`, so those are what this returns.

    ```python
    _parse_paom_string("1;6ES7 512-1CK01-0AB0;V2.9")  # ("5", 209)
    _parse_paom_string("1;6ES7 SIM-01500-APLC;S4.1")  # ("5", 401), PLCSIM Advanced
    _parse_paom_string("1;6FC5 518-4FP00-5AB1;V3.1")  # ("5", 301), SINUMERIK ONE NCU
    _parse_paom_string("1;6FC5 317-4AA01-0AB0;V3.1")  # ("5", 301), NCU 1740.2 (catalog)
    ```

    The reference does this with one case-insensitive pattern over the whole string,
    `^[^;]*;[^;]*[17]\\s?(\\d{3}).*;[VS](\\d{1,2}\\.\\d+)$`. Its greedy `[^;]*` takes the
    last model number in the second field, which is how PLCSIM's "SIM-01500" reads as
    model 500. This parses the same way, in linear time on untrusted input, except
    that it tolerates more than one space in front of the model number, and rejects
    a minor version of more than four digits and a newline anywhere (the reference's
    `.` stops at a newline after the model number, but its `[^;]*` and `$` let one
    through elsewhere).

    A SINUMERIK ONE order number, which the reference does not read, counts as an
    S7-1500, and a SIPLUS RAIL one ("6AG2 214-...", also unread there) as the series
    after "6AG2". The device string above is the one reported in #266; which exchange that
    NCU accepts has not been confirmed on a device.

    :param version_string: PAOM string from `extract_session_version_string`.
    :return: The series digit and firmware number, or None when either is unreadable.

    Reference: thomas-v2/S7CommPlusDriver/Legitimation/Legitimation.cs, lines 48-51
    at commit dbd61e4
    """
    fields = version_string.split(";")
    if len(fields) < 3 or "\n" in version_string:
        return None

    firmware = _FIRMWARE.fullmatch(fields[-1])
    if firmware is None:
        return None
    siplus_rail = _SIPLUS_RAIL_MODEL_NUMBER.match(fields[1])
    if _SINUMERIK_MODEL_NUMBER.match(fields[1]):
        series = "5"
    elif siplus_rail:
        series = siplus_rail.group(1)
    else:
        models = _MODEL_NUMBER.findall(fields[1])
        if not models:
            return None
        series = models[-1][0]

    major, minor = firmware.groups()
    return series, int(major) * 100 + int(minor)


def extract_session_version_string(raw: bytes) -> Optional[str]:
    """Extract the device PAOM string from a raw ServerSessionVersion value.

    The value is the typed ServerSessionVersion captured from the CreateObject
    response. Element `Ids.SESSION_VERSION_SYSTEM_PAOM_STRING` holds the device
    identity and firmware version as a WString.

    ```python
    version = extract_session_version_string(connection.server_session_version)
    # '1;6ES7 512-1CK01-0AB0;V2.9'
    ```

    :param raw: Raw typed ServerSessionVersion value (flags + datatype + struct data).
    :return: The PAOM string, or None when the element is absent or undecodable.
    """
    needle = encode_uint32_vlq(Ids.SESSION_VERSION_SYSTEM_PAOM_STRING)
    search_from = 0
    while True:
        index = raw.find(needle, search_from)
        if index < 0:
            return None
        search_from = index + 1
        # [VLQ key][flags][datatype][VLQ length][utf-8 bytes]
        length_at = index + len(needle) + 2
        if length_at > len(raw) or raw[length_at - 1] != DataType.WSTRING:
            continue
        try:
            length, consumed = decode_uint32_vlq(raw, length_at)
        except ValueError:
            continue
        start = length_at + consumed
        if start + length > len(raw):
            continue
        try:
            return raw[start : start + length].decode("utf-8")
        except UnicodeDecodeError:
            continue


# Element ids of the ServerSessionVersion struct (314): the negotiated OMS
# session version (315, SystemOMS) and its project-side counterpart (316,
# ProjectOMS). ProjectOMS == 0 means the controller has no project loaded.
# Reference: thomas-v2/S7CommPlusDriver/Core/Ids.cs (LID_SessionVersion.*)
SESSION_VERSION_SYSTEM_OMS_ID = 315
SESSION_VERSION_PROJECT_OMS_ID = 316

# Element value types whose length is a VLQ prefix, so a struct walk can skip
# past them without knowing their layout.
_LENGTH_PREFIXED_ELEMENT_TYPES = frozenset({DataType.WSTRING, DataType.BLOB, DataType.S7STRING})

# The OMS session version space: 64..448 in steps of 64, V1..V7. The negotiated
# SystemOMS gates which optional request fields the PLC understands; the
# per-version field layouts are not pinned here, only the version numbering.
# Source: TIA Portal session captures; not verified against a live PLC.
OMS_SESSION_VERSION_VALUES = {f"V{index}": 64 * index for index in range(1, 8)}


def oms_session_version_name(value: int) -> str:
    """Name an OMS session version value, ``"V1"``..``"V7"``.

    Unknown values (a future firmware's version, or a non-version number)
    render as ``"OMS <value>"`` rather than raising, so callers logging or
    displaying the negotiated version degrade gracefully.
    """
    for name, version_value in OMS_SESSION_VERSION_VALUES.items():
        if value == version_value:
            return name
    return f"OMS {value}"


class StructElement(NamedTuple):
    """One sized element of a struct typed value: ``[VLQ key][flags][datatype][value]``."""

    key: int
    flags: int
    datatype: int
    value_start: int
    end: int


def iter_struct_elements(raw: bytes) -> Iterator[StructElement]:
    """Walk the elements of a struct typed value at their boundaries.

    A raw typed value is ``[flags][STRUCT][fixed u32 struct id][elements...][terminator]``
    where each element is ``[VLQ key][flags][datatype][value]``. Walking at
    element boundaries (rather than searching for key bytes, which can match
    inside another element's data) yields every element the walk can size.

    The walk stops at the terminator, at an element type whose length it cannot
    determine, or at damage; a caller that rewrites values must copy the bytes
    after the last yielded element verbatim. A value that is not a struct yields
    nothing.
    """
    if len(raw) < 2 or raw[1] != DataType.STRUCT:
        return
    offset = 6  # flags + datatype + 4-byte fixed struct id
    while offset < len(raw):
        try:
            key, consumed = decode_uint32_vlq(raw, offset)
        except ValueError:
            return
        offset += consumed
        if key == 0:  # struct terminator
            return
        if offset + 2 > len(raw):
            return
        flags = raw[offset]
        datatype = raw[offset + 1]
        value_start = offset + 2
        if not flags & 0x10 and datatype == DataType.UDINT:
            try:
                _, consumed = decode_uint32_vlq(raw, value_start)
            except ValueError:
                return
            end = value_start + consumed
        elif not flags & 0x10 and datatype in _LENGTH_PREFIXED_ELEMENT_TYPES:
            # WSTRING/BLOB/string elements carry their byte length as a VLQ
            # prefix, so the walk can continue past them — the PAOM string
            # (element 319) sits between the version elements on real PLCs.
            try:
                length, consumed = decode_uint32_vlq(raw, value_start)
            except ValueError:
                return
            end = value_start + consumed + length
            if end > len(raw):
                return
        else:
            # An element whose length we cannot determine: stop rather than
            # guess a boundary.
            return
        yield StructElement(key, flags, datatype, value_start, end)
        offset = end


def _iter_struct_element_uints(raw: bytes) -> dict[int, int]:
    """Walk the elements of a ServerSessionVersion struct value by boundary.

    A raw typed value is ``[flags][STRUCT][fixed u32 struct id][elements...][terminator]``
    where each element is ``[VLQ key][flags][datatype][value]``. Walking at
    element boundaries (rather than searching for key bytes, which can match
    inside another element's data) returns the UDINT elements keyed by id.
    Malformed values yield whatever decoded before the damage; a value that
    is not a struct at all yields an empty dict.
    """
    elements: dict[int, int] = {}
    for element in iter_struct_elements(raw):
        if not element.flags & 0x10 and element.datatype == DataType.UDINT:
            value, _ = decode_uint32_vlq(raw, element.value_start)
            elements[element.key] = value
    return elements


def extract_session_oms_version(raw: bytes) -> Optional[tuple[int, Optional[int]]]:
    """Read (SystemOMS, ProjectOMS) from a raw ServerSessionVersion value.

    SystemOMS is the negotiated OMS session version (64..448, V1..V7); it
    gates which optional request fields the PLC understands. ProjectOMS is
    the version of the loaded project; an explicit 0 means the controller has
    no project loaded, which otherwise surfaces as confusing generic session
    failures when a caller tries to browse.

    Returns None when the struct carries no readable SystemOMS, which is the
    case for the bare-UDINT ServerSessionVersion older emulators and PLCs
    send. ProjectOMS is None when element 316 is absent: absent is not the
    same as an explicit "no project", and only the explicit 0 is reported as
    one.

    ```python
    system_oms, project_oms = extract_session_oms_version(connection.server_session_version)
    ```
    """
    elements = _iter_struct_element_uints(raw)
    system_oms = elements.get(SESSION_VERSION_SYSTEM_OMS_ID)
    if system_oms is None:
        return None
    return system_oms, elements.get(SESSION_VERSION_PROJECT_OMS_ID)


def decide_legitimation_mode(version_string: str) -> Optional[LegitimationType]:
    """Decide legacy (SHA-1 XOR) vs new (AES-256-CBC) legitimation from the firmware.

    ```python
    decide_legitimation_mode("1;6ES7 512-1CK01-0AB0;V2.9")  # LegitimationType.LEGACY
    decide_legitimation_mode("1;6ES7 SIM-01500-APLC;S4.1")  # LegitimationType.NEW (PLCSIM Advanced)
    ```

    :param version_string: PAOM string from `extract_session_version_string`.
    :return: The mode to use, or None when the device or firmware does not
        support legitimation at all.

    Reference: thomas-v2/S7CommPlusDriver/Legitimation/Legitimation.cs
    """
    parsed = _parse_paom_string(version_string)
    if parsed is None:
        logger.warning(f"Could not extract the firmware version from {version_string!r}")
        return None
    series, firmware = parsed

    if series == "5":  # S7-1500
        if firmware < 209:
            return None
        return LegitimationType.LEGACY if firmware < 301 else LegitimationType.NEW
    if series == "2" and _S7_1200_G2_ORDER_NUMBER.match(version_string.split(";")[1]):  # S7-1200 G2
        return LegitimationType.NEW
    if series == "2":  # S7-1200
        if firmware < 403:
            return None
        return LegitimationType.LEGACY if firmware < 407 else LegitimationType.NEW
    if series == "6":  # S7-1507S software controller
        if firmware < 2109:
            return None
        return LegitimationType.LEGACY
    return None


def derive_legitimation_key(oms_secret: bytes) -> bytes:
    """Derive AES-256 key from TLS OMS exporter secret.

    Args:
        oms_secret: 32-byte OMS exporter secret from TLS session

    Returns:
        32-byte AES-256 key
    """
    return hashlib.sha256(oms_secret).digest()


def build_legacy_response(password: str, challenge: bytes) -> bytes:
    """Build legacy legitimation response (SHA-1 XOR).

    Args:
        password: PLC password
        challenge: 20-byte challenge from PLC

    Returns:
        Response bytes (SHA-1 hash XORed with challenge)
    """
    password_hash = hashlib.sha1(password.encode("utf-8")).digest()  # noqa: S324
    return bytes(a ^ b for a, b in zip(password_hash, challenge[:20]))


def build_new_response(
    password: str,
    challenge: bytes,
    oms_secret: bytes,
    username: str = "",
) -> bytes:
    """Build new legitimation response (AES-256-CBC encrypted).

    Requires the ``cryptography`` package.

    Args:
        password: PLC password
        challenge: Challenge from PLC (first 16 bytes used as IV)
        oms_secret: 32-byte OMS exporter secret
        username: Optional username (empty string for legacy-style new auth)

    Returns:
        AES-256-CBC encrypted response

    Raises:
        NotImplementedError: If ``cryptography`` is not installed
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
    except ImportError:
        raise NotImplementedError(
            "AES-256-CBC legitimation requires the 'cryptography' package. Install with: pip install s7commplus"
        )

    key = derive_legitimation_key(oms_secret)
    iv = bytes(challenge[:16])

    payload = _build_legitimation_payload(password, username)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(payload) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    result: bytes = encryptor.update(padded) + encryptor.finalize()
    return result


def _build_legitimation_payload(password: str, username: str = "") -> bytes:
    """Build the plaintext payload that new-mode legitimation encrypts.

    An empty username selects legacy-style credentials, where the password travels as its SHA-1 hash.
    Both credentials are Blob values, so each carries a blob root id (0) before its length, as
    every other Blob does. Without it, PLCSIM Advanced V8.0 refused every attempt, whatever the
    password.

    Reference: thomas-v2/S7CommPlusDriver/Legitimation/Legitimation.cs (buildLegitimationPayload)
    and Core/PValue.cs (ValueBlob.Serialize), commit dbd61e4
    """
    if username:
        legitimation_type = LegitimationType.NEW
        password_data = password.encode("utf-8")
    else:
        legitimation_type = LegitimationType.LEGACY
        password_data = hashlib.sha1(password.encode("utf-8")).digest()  # noqa: S324

    # Struct with 3 elements
    result = bytearray()
    result += bytes([0x00, DataType.STRUCT])
    result += struct.pack(">I", Ids.LEGITIMATION_PAYLOAD_STRUCT)

    # Element 1: LegitimationType
    result += encode_uint32_vlq(Ids.LEGITIMATION_PAYLOAD_TYPE)
    result += bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(legitimation_type)

    # Element 2: Username blob
    result += encode_uint32_vlq(Ids.LEGITIMATION_PAYLOAD_USERNAME)
    result += encode_pvalue_blob(username.encode("utf-8"))

    # Element 3: Password blob
    result += encode_uint32_vlq(Ids.LEGITIMATION_PAYLOAD_PASSWORD)
    result += encode_pvalue_blob(password_data)

    result += bytes([0x00])  # list terminator
    return bytes(result)


class LegitimationState:
    """Tracks legitimation state for a connection."""

    def __init__(self, oms_secret: Optional[bytes] = None) -> None:
        self._oms_key: Optional[bytes] = None
        if oms_secret:
            self._oms_key = derive_legitimation_key(oms_secret)
        self._authenticated = False

    @property
    def authenticated(self) -> bool:
        return self._authenticated

    def mark_authenticated(self) -> None:
        self._authenticated = True

    def rotate_key(self) -> None:
        """Rotate the OMS-derived key (called after each legitimation)."""
        if self._oms_key:
            self._oms_key = hashlib.sha256(self._oms_key).digest()
