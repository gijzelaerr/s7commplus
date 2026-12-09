"""A session CreateObject reports as already legitimized gets no V1 password legitimation (#34).

Two CPU 1517-3 PN/DP on FW V3.1 without access protection answer CreateObject
with ``0x60228000012D0011`` (SESSION_PRE_LEGITIMIZED). Given a password anyway,
they refuse the legitimation blob with an integrity error (-351) and drop the
session.
"""

from __future__ import annotations

import logging

import pytest

from s7commplus.codec import encode_header
from s7commplus.connection import S7CommPlusConnection
from s7commplus.protocol import DataType, ElementID, ObjectId, ProtocolVersion
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq

PRE_LEGITIMIZED = 0x60228000012D0011


def _create_object_reply(return_value: int) -> bytes:
    body = bytes([0x32, 0x00, 0x00, 0x04, 0xCA, 0x00, 0x00, 0x00, 0x01, 0x00])  # opcode .. transport
    body += encode_uint64_vlq(return_value)
    body += bytes([2]) + encode_uint32_vlq(0x70000FE8) + encode_uint32_vlq(0x70000FE9)
    body += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(ObjectId.SERVER_SESSION_VERSION)
    body += bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(3)
    return encode_header(ProtocolVersion.V1, len(body)) + body


@pytest.mark.parametrize(
    ("return_value", "pre_legitimized"),
    [(PRE_LEGITIMIZED, True), (0x4000800000000011, True), (0, False)],
)
def test_create_object_reply_records_a_pre_legitimized_session(return_value: int, pre_legitimized: bool) -> None:
    conn = S7CommPlusConnection("127.0.0.1")
    conn._apply_create_object_reply(_create_object_reply(return_value))
    assert conn._session_id == 0x70000FE8
    assert conn._session_pre_legitimized is pre_legitimized


@pytest.mark.parametrize(
    ("password", "pre_legitimized", "wanted"),
    [("", False, False), ("", True, False), ("secret", False, True), ("secret", True, False)],
)
def test_post_auth_legitimation_is_wanted_only_with_a_password_and_no_pre_legitimation(
    password: str, pre_legitimized: bool, wanted: bool
) -> None:
    conn = S7CommPlusConnection("127.0.0.1")
    conn._session_pre_legitimized = pre_legitimized
    assert conn._wants_post_auth_legitimation(password) is wanted


@pytest.mark.parametrize(("level", "warned"), [(0, False), (1, False), (3, True)])
def test_an_unused_password_on_a_restricted_session_is_a_warning(
    level: int, warned: bool, caplog: pytest.LogCaptureFixture
) -> None:
    conn = S7CommPlusConnection("127.0.0.1")
    conn._session_pre_legitimized = True
    conn._protection_level = level
    with caplog.at_level(logging.WARNING):
        conn._warn_if_password_unused("secret")
    assert ("password was not sent" in caplog.text) is warned
