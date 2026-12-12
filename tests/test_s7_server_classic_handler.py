"""The emulator's ``classic_handler``: classic S7 and S7CommPlus on one port."""

import socket
import struct
import threading
import time
from collections.abc import Generator

import pytest

from s7commplus import Client
from s7commplus.server import S7CommPlusServer, forward_to


def _connection_request(called_tsap: bytes) -> bytes:
    """A TPKT + COTP Connection Request asking for ``called_tsap``, as a client sends it."""
    params = struct.pack(">BBH", 0xC1, 2, 0x0100) + struct.pack(">BB", 0xC2, len(called_tsap)) + called_tsap
    params += struct.pack(">BBB", 0xC0, 1, 0x0A)
    cotp = struct.pack(">BBHHB", 6 + len(params), 0xE0, 0, 0x0001, 0) + params
    return struct.pack(">BBH", 3, 0, 4 + len(cotp)) + cotp


CLASSIC_CR = _connection_request(b"\x01\x02")  # rack 0, slot 2


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


class _Recorder:
    """A classic handler that records the first frame it reads and answers it."""

    def __init__(self) -> None:
        self.received: list[bytes] = []
        self.addresses: list[tuple[str, int]] = []
        self.called = threading.Event()

    def __call__(self, sock: socket.socket, address: tuple[str, int]) -> None:
        self.addresses.append(address)
        self.received.append(_recv_exact(sock, len(CLASSIC_CR)))
        sock.sendall(b"classic")
        self.called.set()


@pytest.fixture()
def recorder() -> _Recorder:
    return _Recorder()


@pytest.fixture()
def server(recorder: _Recorder) -> Generator[S7CommPlusServer, None, None]:
    srv = S7CommPlusServer(classic_handler=recorder)
    srv.register_raw_db(1, bytearray(b"\x11\x22\x33\x44") + bytearray(12))
    srv.start(host="127.0.0.1", port=0)
    yield srv
    srv.stop()


def test_classic_connection_goes_to_the_handler_untouched(server: S7CommPlusServer, recorder: _Recorder) -> None:
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.sendall(CLASSIC_CR)
        assert _recv_exact(sock, 7) == b"classic"
    assert recorder.called.wait(5)
    assert recorder.received == [CLASSIC_CR]
    assert recorder.addresses[0][0] == "127.0.0.1"


def test_connection_request_split_over_two_segments_is_still_recognised(server: S7CommPlusServer, recorder: _Recorder) -> None:
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(CLASSIC_CR[:6])
        time.sleep(0.05)
        sock.sendall(CLASSIC_CR[6:])
        assert _recv_exact(sock, 7) == b"classic"
    assert recorder.received == [CLASSIC_CR]


def test_s7commplus_clients_are_still_served(server: S7CommPlusServer, recorder: _Recorder) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=server.port)
        assert client.db_read(1, 0, 4) == b"\x11\x22\x33\x44"
    assert not recorder.called.is_set()


@pytest.mark.parametrize("called_tsap", [b"SIMATIC-ROOT-HMI", b"SIMATIC-ROOT-ES", b"SIMATIC-ROOT-PG"])
def test_s7commplus_tsaps_get_the_emulators_connection_confirm(
    server: S7CommPlusServer, recorder: _Recorder, called_tsap: bytes
) -> None:
    with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
        sock.sendall(_connection_request(called_tsap))
        tpkt = _recv_exact(sock, 4)
        cotp = _recv_exact(sock, struct.unpack(">H", tpkt[2:])[0] - 4)
    assert cotp[1] == 0xD0  # COTP CC
    assert not recorder.called.is_set()


def test_without_a_handler_a_classic_request_is_answered_as_before() -> None:
    with S7CommPlusServer() as srv:
        srv.start(host="127.0.0.1", port=0)
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
            sock.sendall(CLASSIC_CR)
            tpkt = _recv_exact(sock, 4)
            cotp = _recv_exact(sock, struct.unpack(">H", tpkt[2:])[0] - 4)
        assert cotp[1] == 0xD0


def test_forward_to_relays_both_ways() -> None:
    upstream = socket.create_server(("127.0.0.1", 0))
    received: list[bytes] = []

    def echo_once() -> None:
        conn, _ = upstream.accept()
        with conn:
            data = _recv_exact(conn, len(CLASSIC_CR))
            received.append(data)
            conn.sendall(b"echo:" + data)

    thread = threading.Thread(target=echo_once, daemon=True)
    thread.start()
    try:
        with S7CommPlusServer(classic_handler=forward_to("127.0.0.1", upstream.getsockname()[1])) as srv:
            srv.start(host="127.0.0.1", port=0)
            with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
                sock.sendall(CLASSIC_CR)
                assert _recv_exact(sock, 5 + len(CLASSIC_CR)) == b"echo:" + CLASSIC_CR
                # The upstream closed its side, so the relay closes the client's too.
                assert sock.recv(1) == b""
        thread.join(5)
        assert received == [CLASSIC_CR]
    finally:
        upstream.close()


def test_stop_closes_a_relayed_connection() -> None:
    upstream = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []

    def hold_open() -> None:
        conn, _ = upstream.accept()
        held.append(conn)  # never answers and never closes

    thread = threading.Thread(target=hold_open, daemon=True)
    thread.start()
    try:
        srv = S7CommPlusServer(classic_handler=forward_to("127.0.0.1", upstream.getsockname()[1]))
        srv.start(host="127.0.0.1", port=0)
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
            sock.sendall(CLASSIC_CR)
            thread.join(5)
            srv.stop()
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass  # Windows resets a socket closed with unread data; the connection is gone either way
    finally:
        for conn in held:
            conn.close()
        upstream.close()
