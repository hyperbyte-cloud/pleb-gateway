"""WebSockets."""
import signal
import socket
import struct
import threading
import time

from harness import (
    BIG, Backend, Gateway, Secure, admin, context, log_lines, numbers, on_both, over_tls, read_exactly, soon,
    test, to,
)


def upgrade(g, scheme="http", path="/ws", more="Upgrade: websocket\r\nConnection: Upgrade\r\n", early=b""):
    """Asks for a WebSocket. Returns the socket, the head of the answer, and what came after it."""
    raw_socket = socket.create_connection(("127.0.0.1", g.http if scheme == "http" else g.https), 10)
    s = raw_socket if scheme == "http" else context(["http/1.1"]).wrap_socket(raw_socket, server_hostname="localhost")
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: h\r\n{more}Sec-WebSocket-Key: k\r\n\r\n".encode() + early)
    got = b""
    while b"\r\n\r\n" not in got:
        part = s.recv(65536)
        assert part, got
        got += part
    head, rest = got.split(b"\r\n\r\n", 1)
    return s, head.decode(), rest


def read_n(s, n, have=b""):
    while len(have) < n:
        part = s.recv(1 << 20)
        assert part, f"the end after {len(have)} bytes"
        have += part
    return have


@test("gateway")
@on_both
def websocket_echo(scheme):
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}], start=False) as g:
        get = admin(g)
        s, head, rest = upgrade(g, scheme)
        lines = head.lower().split("\r\n")
        assert lines[0].startswith("http/1.1 101 ") and "upgrade: websocket" in lines and "connection: upgrade" in lines and "sec-websocket-accept: x" in lines, head
        assert read_n(s, 2, rest) == b"hi"
        assert dict(a.seen[-1][2])["Sec-WebSocket-Key"] == "k" and dict(a.seen[-1][2])["X-Forwarded-Proto"] == scheme
        for text in (b"one", b"two"):
            s.sendall(text)
            assert s.recv(100) == text
        assert numbers(get()[1])["pleb_gateway_tunnels"] == 1
        # Neither side reads before it has sent everything.
        sender = threading.Thread(target=s.sendall, args=(BIG,))
        sender.start()
        time.sleep(0.3)
        assert read_n(s, len(BIG)) == BIG
        sender.join()
        s.sendall(b"bye")
        assert read_n(s, 8) == b"farewell" and s.recv(100) == b""
        s.close()
        soon(lambda: numbers(get()[1])["pleb_gateway_tunnels"] == 0 and numbers(get()[1])["pleb_gateway_connections"] == 0)
        n = numbers(get()[1])
        assert n[f'pleb_gateway_requests_total{{listener="{"web" if scheme == "http" else "secure"}",route="all",status="101"}}'] == 1
        soon(lambda: len(log_lines(g)) == 1)
        line = log_lines(g)[0]
        assert line["status"] == 101 and line["received"] > len(BIG) and line["sent"] > len(BIG) and line["duration_ms"] > 300, line


@test("gateway")
def half_closed_tunnel():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        s, _, rest = upgrade(g)
        read_n(s, 2, rest)
        s.sendall(b"last words")
        s.shutdown(socket.SHUT_WR)
        got = b""
        while (part := s.recv(100)):
            got += part
        assert got == b"last words!"
        # A client that is gone takes the backend's connection with it.
        closed = a.closed
        s, _, rest = upgrade(g)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        soon(lambda: a.closed == closed + 1)


@test("gateway")
@on_both
def a_refused_upgrade_is_an_ordinary_answer(scheme):
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        s, head, rest = upgrade(g, scheme, path="/hello")
        assert head.startswith("HTTP/1.1 200 ") and "Connection: keep-alive" in head and read_n(s, 1, rest) == b"a"
        s.sendall(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        assert s.recv(1000).startswith(b"HTTP/1.1 200 ")


@test("gateway")
def early_data_waits_for_the_101():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        s, head, rest = upgrade(g, early=b"early")
        assert head.startswith("HTTP/1.1 101 ") and read_n(s, 7, rest) == b"hiearly" and a.early is False
        # What looks like another request does not become one if the answer is no.
        before = len(a.seen)
        s, head, rest = upgrade(g, path="/no", early=b"GET /smuggled HTTP/1.1\r\nHost: h\r\n\r\n")
        assert head.startswith("HTTP/1.1 200 ") and "Connection: close" in head
        while (part := s.recv(1000)):
            rest += part
        assert rest == b"a" and [x[1] for x in a.seen[before:]] == ["/no"]


@test("gateway")
def h2c_is_never_passed_on():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        for more in ("Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAA\r\n", "Connection: Upgrade\r\nUpgrade: websocket, h2c\r\n"):
            _, head, _ = upgrade(g, path="/", more=more)
            names = [k.lower() for k, _ in a.seen[-1][2]]
            assert head.startswith("HTTP/1.1 200 ") and not {"upgrade", "http2-settings", "connection"} & set(names), names


@test("gateway")
def an_unasked_101_is_502():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        assert g.ask(path="/unasked-101").status == 502
        assert upgrade(g, path="/101-to-h2c")[1].startswith("HTTP/1.1 502 ")


@test("gateway")
@on_both
def quiet_tunnels_end(scheme):
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a"), "timeouts": {"request_ms": 500}}], timeouts={"tunnel_idle_ms": 1200, "progress_ms": 300}) as g:
        s, _, rest = upgrade(g, scheme)
        read_n(s, 2, rest)
        for _ in range(3):
            time.sleep(0.7)
            s.sendall(b"still here")
            assert s.recv(100) == b"still here"
        start = time.time()
        assert s.recv(100) == b"" and 1 < time.time() - start < 2


@test("gateway")
def tunnels_end_when_stopping():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        s, _, rest = upgrade(g)
        read_n(s, 2, rest)
        g.reload(services={"b": {"endpoints": []}}, routes=[{"name": "b", "rules": [{"backends": to("b")}]}])
        s.sendall(b"after a reload")
        assert s.recv(100) == b"after a reload"
        start = time.time()
        g.proc.send_signal(signal.SIGTERM)
        assert s.recv(100) == b"" and g.proc.wait(5) == 0 and time.time() - start < 2


@test("gateway")
def websockets_over_tls():
    b = Secure()
    with Gateway({"x": over_tls(b)}, [{"backends": to("x")}]) as g:
        for scheme in ("http", "https"):
            s = socket.create_connection(("127.0.0.1", g.http if scheme == "http" else g.https), 10)
            if scheme == "https":
                s = context().wrap_socket(s, server_hostname="localhost")
            s.sendall(b"GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\nearly")
            head = b""
            while not head.endswith(b"EARLY"):
                head += s.recv(1000)
            assert head.startswith(b"HTTP/1.1 101 ")
            for size in (3, 20000, 400000):
                s.sendall(b"y" * size)
                assert read_exactly(s, size) == b"Y" * size
            s.close()
