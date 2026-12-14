"""The emulator's password protection over TLS, against both clients' ``authenticate()``.

With ``device_string``, ``protection_level`` and ``password`` the emulator reports a
protection level, serves a challenge, and checks the legacy (SHA-1 XOR) and the new
(AES-256-CBC, OMS exporter secret) legitimation answers with s7commplus's own
builders, refusing a wrong one with the return value a real PLC sends.
"""

import os
import struct
import time
from collections.abc import Generator, Iterator
from contextlib import contextmanager

import pytest

from s7commplus.async_client import S7CommPlusAsyncClient
from s7commplus.client import S7CommPlusClient
from s7commplus.codec import encode_typed_value
from s7commplus.error import S7AuthenticationError, S7ConnectionError
from s7commplus.legitimation import build_legacy_response, derive_legitimation_key, extract_session_version_string
from s7commplus.protocol import AccessLevel, DataType, LegitimationId, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.vlq import encode_uint32_vlq
from tests.test_s7_tls import _generate_self_signed_cert

# decide_legitimation_mode: an S7-1500 below V3.1 legitimates the legacy way, from V3.1 the new way.
LEGACY_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V2.9"
NEW_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V3.1"


@pytest.fixture(scope="module")
def certificate() -> Generator[tuple[str, str], None, None]:
    cert_path, key_path = _generate_self_signed_cert()
    yield cert_path, key_path
    os.unlink(cert_path)
    os.unlink(key_path)


@contextmanager
def emulator(certificate: tuple[str, str], **options: object) -> Iterator[S7CommPlusServer]:
    server = S7CommPlusServer(protocol_version=ProtocolVersion.V2, **options)  # type: ignore[arg-type]
    server.register_raw_db(1, bytearray(range(16)))
    cert_path, key_path = certificate
    server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert_path, tls_key=key_path)
    time.sleep(0.05)
    try:
        yield server
    finally:
        server.stop()


@contextmanager
def connected(server: S7CommPlusServer, certificate: tuple[str, str]) -> Iterator[S7CommPlusClient]:
    client = S7CommPlusClient()
    client.connect("127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0])
    try:
        yield client
    finally:
        client.disconnect()


class TestOptions:
    def test_password_needs_a_protection_level(self) -> None:
        with pytest.raises(ValueError, match="protection_level"):
            S7CommPlusServer(protocol_version=ProtocolVersion.V2, password="secret")

    def test_protection_level_is_a_udint(self) -> None:
        with pytest.raises(ValueError, match="UDInt"):
            S7CommPlusServer(protocol_version=ProtocolVersion.V2, protection_level=-1)

    def test_device_string_struct_bytes(self) -> None:
        value = S7CommPlusServer._device_session_version("1;X ;V3.1")
        assert value == bytes.fromhex("0017 0000013a 823f 0015 09") + b"1;X ;V3.1" + b"\x00"
        assert extract_session_version_string(value) == "1;X ;V3.1"

    def test_create_object_without_options_is_unchanged(self) -> None:
        """The default ServerSessionVersion stays a bare UDInt, which the lean-s7commplus tests rely on."""
        response = S7CommPlusServer(protocol_version=ProtocolVersion.V2)._handle_create_object(1, b"")
        udint = encode_uint32_vlq(306) + b"\x00" + encode_typed_value(DataType.UDINT, ProtocolVersion.V2)
        assert udint in response
        assert bytes([DataType.STRUCT]) + struct.pack(">I", 314) not in response

    def test_create_object_carries_the_device_string(self) -> None:
        server = S7CommPlusServer(protocol_version=ProtocolVersion.V2, device_string=NEW_DEVICE)
        response = server._handle_create_object(1, b"")
        assert encode_uint32_vlq(306) + S7CommPlusServer._device_session_version(NEW_DEVICE) in response
        # Attribute 0x0132 is ServerSessionVersion too, so the USInt one is left out.
        assert response.count(b"\xa3" + encode_uint32_vlq(306)) == 1


class TestDefaults:
    def test_stock_emulator_reports_no_protection_level(self, certificate: tuple[str, str]) -> None:
        with emulator(certificate) as server, connected(server, certificate) as client:
            assert client.protection_level is None
            with pytest.raises(S7ConnectionError, match="does not report a protection level"):
                client.authenticate("secret")

    def test_protection_level_without_a_password(self, certificate: tuple[str, str]) -> None:
        with emulator(certificate, protection_level=AccessLevel.READ_ACCESS) as server, connected(server, certificate) as client:
            assert client.protection_level == AccessLevel.READ_ACCESS


class TestLegacy:
    def test_right_password_drops_the_level(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            assert client.protection_level == AccessLevel.HMI_ACCESS
            client.authenticate("secret")
            assert client.protection_level == AccessLevel.NONE
            assert client.db_read(1, 2, 4) == bytes([2, 3, 4, 5])

    def test_wrong_password_is_refused_as_a_real_plc_does(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            with pytest.raises(S7AuthenticationError, match="0x2605990007CD0016"):
                client.authenticate("wrong")
            assert client.protection_level == AccessLevel.HMI_ACCESS
            # A later attempt on the same session gets a fresh challenge.
            client.authenticate("secret")
            assert client.protection_level == AccessLevel.NONE

    def test_legitimated_level_is_settable(self, certificate: tuple[str, str]) -> None:
        options = dict(
            device_string=LEGACY_DEVICE,
            protection_level=AccessLevel.NO_ACCESS,
            password="secret",
            legitimated_level=AccessLevel.READ_ACCESS,
        )
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            client.authenticate("secret")
            assert client.protection_level == AccessLevel.READ_ACCESS

    def test_each_session_has_its_own_level(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server, connected(server, certificate) as first:
            first.authenticate("secret")
            with connected(server, certificate) as second:
                assert second.protection_level == AccessLevel.HMI_ACCESS
            assert first.protection_level == AccessLevel.NONE

    def test_full_access_needs_no_legitimation(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.FULL_ACCESS, password="secret")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            client.authenticate("wrong")  # nothing to do, so nothing is sent
            assert client.protection_level == AccessLevel.FULL_ACCESS
            assert all(state.challenge is None for state in server._legitimation.values())


class TestNew:
    @pytest.mark.parametrize("username", ["", "admin"])
    def test_right_password_drops_the_level(self, certificate: tuple[str, str], username: str) -> None:
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.NO_ACCESS, password="sécret", username=username)
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            client.authenticate("sécret", username)
            assert client.protection_level == AccessLevel.NONE
            # Both sides rolled the key: a second legitimation on the session still matches.
            (state,) = server._legitimation.values()
            state.level = AccessLevel.NO_ACCESS
            client._connection._protection_level = AccessLevel.NO_ACCESS
            client.authenticate("sécret", username)
            assert client.protection_level == AccessLevel.NONE

    def test_wrong_password(self, certificate: tuple[str, str]) -> None:
        """Refused with the security subsystem's ACCESS_DENIED; the level stays."""
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret", username="admin")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            with pytest.raises(S7AuthenticationError, match="0x80008318FFFFFF9C"):
                client.authenticate("wrong", "admin")
            assert client.protection_level == AccessLevel.HMI_ACCESS

    @pytest.mark.parametrize("username", ["", "admin"])
    def test_right_password_after_a_refused_one(self, certificate: tuple[str, str], username: str) -> None:
        """The PLC rolls the OMS key for a refused answer too, so the client must roll it as well.

        Before the fix the client rolled it only after an accepted answer, and the
        right password on the same session was then refused as well.
        """
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret", username=username)
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            for _ in range(2):
                with pytest.raises(S7AuthenticationError, match="0x80008318FFFFFF9C"):
                    client.authenticate("wrong", username)
            client.authenticate("secret", username)
            assert client.protection_level == AccessLevel.NONE
            assert client.db_read(1, 2, 4) == bytes([2, 3, 4, 5])

    def test_wrong_user_is_refused(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret", username="admin")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            with pytest.raises(S7AuthenticationError):
                client.authenticate("secret", "operator")
            assert client.protection_level == AccessLevel.HMI_ACCESS

    @pytest.mark.asyncio
    async def test_async_right_password_after_a_refused_one(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server:
            client = S7CommPlusAsyncClient()
            await client.connect("127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0])
            try:
                with pytest.raises(S7AuthenticationError, match="0x80008318FFFFFF9C"):
                    await client.authenticate("wrong")
                await client.authenticate("secret")
                assert client.protection_level == AccessLevel.NONE
            finally:
                await client.disconnect()

    @pytest.mark.asyncio
    async def test_async_client(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server:
            for password, level in (("wrong", AccessLevel.HMI_ACCESS), ("secret", AccessLevel.NONE)):
                client = S7CommPlusAsyncClient()
                await client.connect("127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0])
                try:
                    if password == "wrong":
                        with pytest.raises(S7AuthenticationError):
                            await client.authenticate(password)
                    else:
                        await client.authenticate(password)
                    assert client.protection_level == level
                finally:
                    await client.disconnect()


@pytest.mark.asyncio
async def test_async_legacy(certificate: tuple[str, str]) -> None:
    options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
    with emulator(certificate, **options) as server:
        client = S7CommPlusAsyncClient()
        await client.connect("127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0])
        try:
            with pytest.raises(S7AuthenticationError, match="0x2605990007CD0016"):
                await client.authenticate("wrong")
            await client.authenticate("secret")
            assert client.protection_level == AccessLevel.NONE
        finally:
            await client.disconnect()


class TestAnswerCheck:
    """``_check_legitimation`` on its own: malformed and unexpected answers are refused."""

    SESSION = 7

    def _server(self) -> S7CommPlusServer:
        server = S7CommPlusServer(
            protocol_version=ProtocolVersion.V2,
            protection_level=AccessLevel.HMI_ACCESS,
            password="secret",
            session_challenge=bytes(range(20)),
        )
        server._protection_value(self.SESSION, bytes(7) + encode_uint32_vlq(LegitimationId.SERVER_SESSION_REQUEST))
        return server

    def _legacy(self, answer: bytes) -> bytes:
        return bytes([0x10, DataType.USINT]) + encode_uint32_vlq(len(answer)) + answer

    def test_right_answer(self) -> None:
        server = self._server()
        answer = self._legacy(build_legacy_response("secret", bytes(range(20))))
        assert server._check_legitimation(self.SESSION, LegitimationId.SERVER_SESSION_RESPONSE, answer, 0) == 0
        assert server._legitimation[self.SESSION].level == AccessLevel.NONE

    @pytest.mark.parametrize(
        "request_data",
        [
            b"",
            bytes([0x10]),
            bytes([0x00, DataType.BLOB]) + bytes(21),  # wrong PValue type for the legacy answer
            bytes([0x10, DataType.USINT, 20]) + bytes(5),  # truncated
            bytes([0x10, DataType.USINT, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),  # VLQ too long
        ],
    )
    def test_malformed_answer_is_refused(self, request_data: bytes) -> None:
        server = self._server()
        refused = server._check_legitimation(self.SESSION, LegitimationId.SERVER_SESSION_RESPONSE, request_data, 0)
        assert refused == 0x2605990007CD0016
        assert server._legitimation[self.SESSION].level == AccessLevel.HMI_ACCESS

    def test_an_answer_without_a_challenge_is_refused(self) -> None:
        server = self._server()
        answer = self._legacy(build_legacy_response("secret", bytes(range(20))))
        assert server._check_legitimation(self.SESSION, LegitimationId.SERVER_SESSION_RESPONSE, answer, 0) == 0
        server._legitimation[self.SESSION].level = AccessLevel.HMI_ACCESS
        # The challenge answered once; replaying the answer is refused.
        assert server._check_legitimation(self.SESSION, LegitimationId.SERVER_SESSION_RESPONSE, answer, 0) != 0

    def test_new_key_rolls_with_every_attempt(self) -> None:
        server = self._server()
        state = server._legitimation[self.SESSION]
        state.oms_secret = bytes(32)
        wrong = bytes([0x00, DataType.BLOB, 0x00, 16]) + bytes(16)
        assert server._check_legitimation(self.SESSION, LegitimationId.LEGITIMATE, wrong, 0) == 0x80008318FFFFFF9C
        assert state.oms_secret == derive_legitimation_key(bytes(32))

    def test_new_answer_without_an_oms_secret_is_refused(self) -> None:
        server = self._server()
        answer = bytes([0x00, DataType.BLOB, 0x00, 16]) + bytes(16)
        assert server._check_legitimation(self.SESSION, LegitimationId.LEGITIMATE, answer, 0) == 0x80008318FFFFFF9C


class TestConnectWithUsername:
    """``connect(username=...)``: a UMAC user login in the new exchange, kept for reconnects."""

    OPTIONS = dict(device_string=NEW_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret", username="admin")

    @staticmethod
    def _connect(server: S7CommPlusServer, certificate: tuple[str, str], password: str, username: str) -> S7CommPlusClient:
        client = S7CommPlusClient()
        client.connect("127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0], password=password, username=username)
        return client

    def test_right_user_drops_the_level(self, certificate: tuple[str, str]) -> None:
        with emulator(certificate, **self.OPTIONS) as server:
            client = self._connect(server, certificate, "secret", "admin")
            try:
                assert client.protection_level == AccessLevel.NONE
                assert client.db_read(1, 2, 4) == bytes([2, 3, 4, 5])
            finally:
                client.disconnect()

    def test_reconnect_logs_in_as_the_same_user(self, certificate: tuple[str, str]) -> None:
        with emulator(certificate, **self.OPTIONS) as server:
            client = self._connect(server, certificate, "secret", "admin")
            try:
                client.reconnect()
                # Each session starts at HMI_ACCESS, so NONE means the new one logged in too.
                assert client.protection_level == AccessLevel.NONE
            finally:
                client.disconnect()

    @pytest.mark.parametrize(("password", "username"), [("secret", "operator"), ("wrong", "admin"), ("secret", "")])
    def test_wrong_user_or_password_is_refused(self, certificate: tuple[str, str], password: str, username: str) -> None:
        with emulator(certificate, **self.OPTIONS) as server:
            with pytest.raises(S7AuthenticationError):
                self._connect(server, certificate, password, username)

    def test_legacy_plc_refuses_a_username_before_any_challenge(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server:
            with pytest.raises(S7ConnectionError, match="only the legacy legitimation"):
                self._connect(server, certificate, "secret", "admin")
            assert all(state.challenge is None for state in server._legitimation.values())

    def test_authenticate_on_a_legacy_plc_refuses_a_username(self, certificate: tuple[str, str]) -> None:
        options = dict(device_string=LEGACY_DEVICE, protection_level=AccessLevel.HMI_ACCESS, password="secret")
        with emulator(certificate, **options) as server, connected(server, certificate) as client:
            with pytest.raises(S7ConnectionError, match="only the legacy legitimation"):
                client.authenticate("secret", "admin")
            assert client.protection_level == AccessLevel.HMI_ACCESS

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            (dict(use_tls=True, username="admin"), "needs a password"),
            (dict(use_tls=True, username="admin", password=""), "needs a password"),
            (dict(use_tls=False, username="admin", password="secret"), "requires use_tls=True"),
        ],
    )
    def test_usage_errors_before_any_io(self, kwargs: dict[str, object], message: str) -> None:
        client = S7CommPlusClient()
        with pytest.raises(ValueError, match=message):
            client.connect("192.0.2.1", port=1, **kwargs)  # type: ignore[arg-type]
        assert client._connect_params is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            (dict(use_tls=True, username="admin"), "needs a password"),
            (dict(use_tls=False, username="admin", password="secret"), "requires use_tls=True"),
        ],
    )
    async def test_async_usage_errors_before_any_io(self, kwargs: dict[str, object], message: str) -> None:
        client = S7CommPlusAsyncClient()
        with pytest.raises(ValueError, match=message):
            await client.connect("192.0.2.1", port=1, **kwargs)  # type: ignore[arg-type]
        assert client._connect_params is None

    @pytest.mark.asyncio
    async def test_async_right_and_wrong_logins(self, certificate: tuple[str, str]) -> None:
        with emulator(certificate, **self.OPTIONS) as server:
            for password, username in (("secret", "operator"), ("wrong", "admin")):
                refused = S7CommPlusAsyncClient()
                with pytest.raises(S7AuthenticationError):
                    await refused.connect(
                        "127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0], password=password, username=username
                    )
            client = S7CommPlusAsyncClient()
            await client.connect(
                "127.0.0.1", port=server.port, use_tls=True, tls_ca=certificate[0], password="secret", username="admin"
            )
            try:
                assert client.protection_level == AccessLevel.NONE
                await client.reconnect()
                assert client.protection_level == AccessLevel.NONE
                assert await client.db_read(1, 0, 2) == bytes([0, 1])
            finally:
                await client.disconnect()


def test_auto_tls_does_not_fall_back_with_a_username() -> None:
    from s7commplus.connection import _plaintext_fallback_refusal

    assert _plaintext_fallback_refusal({"username": "admin"}) == "a user name is given"
    assert _plaintext_fallback_refusal({"username": ""}) is None
