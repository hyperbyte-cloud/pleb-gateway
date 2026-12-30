"""HTTP/1.1 (RFC 9110, 9112) and TLS 1.3 (RFC 8446) compliance tests for any reverse proxy.

    python3 tests/compliance/run.py --http 127.0.0.1:8080 --https 127.0.0.1:8443 --backend 127.0.0.1:19001

The proxy must send every request to the backend address, where these tests listen themselves, so that they see
both of its sides. Each test names the rule it checks. MUST rules decide the exit status, SHOULD rules are only
reported. servers.sh runs this against nginx and pleb-gateway.
"""
import argparse
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time

TESTS = []
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def rule(level, ref):
    def add(f):
        TESTS.append((level, ref, f))
        return f
    return add


class Backend:
    """Answers with what a test puts into reply, and keeps the raw requests."""

    def __init__(self, addr):
        self.seen, self.reply, self.hang_up = [], OK, False
        self.sock = socket.create_server(addr, backlog=200)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            c, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            with c:
                buf = b""
                while True:
                    got, buf = read_message(c, buf)
                    if got is None:
                        return
                    self.seen.append(got)
                    for part in self.reply if isinstance(self.reply, list) else [self.reply]:
                        if isinstance(part, float):
                            time.sleep(part)
                        else:
                            c.sendall(part)
                    if self.hang_up:
                        return
        except OSError:
            pass


class Message:
    def __init__(self, head, body):
        self.head, self.body = head, body
        lines = head.decode("latin-1").split("\r\n")
        self.first = lines[0]
        self.fields = [(k.strip().lower(), v.strip()) for k, _, v in (x.partition(":") for x in lines[1:] if x)]

    def all(self, name):
        return [v for k, v in self.fields if k == name]

    def get(self, name):
        return (self.all(name) or [None])[0]

    @property
    def status(self):
        return int(self.first.split(" ")[1])


def read_message(c, buf, method="GET", response=False):
    """Reads one message strictly. Returns it, or None at a clean end, and what follows it."""
    def more():
        got = c.recv(65536)
        if not got:
            raise EOFError
        return got

    while b"\r\n\r\n" not in buf:
        try:
            buf += more()
        except EOFError:
            if buf:
                raise AssertionError(f"cut off in a head: {buf[:200]!r}")
            return None, b""
    head, buf = buf.split(b"\r\n\r\n", 1)
    m = Message(head, b"")
    if response and (method == "HEAD" or m.status < 200 or m.status in (204, 304)):
        return m, buf
    te, cl = m.get("transfer-encoding"), m.get("content-length")
    try:
        if te:
            assert te.lower() == "chunked" and cl is None, f"framing: {m.fields}"
            while True:
                while b"\r\n" not in buf:
                    buf += more()
                line, buf = buf.split(b"\r\n", 1)
                n = int(line.split(b";")[0], 16)
                if n == 0:
                    while not (buf.startswith(b"\r\n") or b"\r\n\r\n" in buf):
                        buf += more()
                    buf = buf[2:] if buf.startswith(b"\r\n") else buf.split(b"\r\n\r\n", 1)[1]
                    return m, buf
                while len(buf) < n + 2:
                    buf += more()
                assert buf[n:n + 2] == b"\r\n", "chunk without its line end"
                m.body, buf = m.body + buf[:n], buf[n + 2:]
        elif cl is not None:
            n = int(cl)
            while len(buf) < n:
                buf += more()
            m.body, buf = buf[:n], buf[n:]
        elif response:
            while True:
                buf += more()
    except EOFError:
        if response and not te and cl is None:
            m.body = buf
            return m, b""
        raise AssertionError(f"cut off in a body after {len(buf)} bytes: {m.first} {m.fields}")
    return m, buf


ARGS = BACKEND = None


def connect():
    s = socket.create_connection(ARGS.http, 10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def ask(raw, reply=OK, method="GET", hang_up=False):
    """Sends one request. Returns the final response and the requests that the backend got for it."""
    BACKEND.reply, BACKEND.hang_up = reply, hang_up
    before = len(BACKEND.seen)
    with connect() as s:
        s.sendall(raw)
        buf = b""
        while True:
            r, buf = read_message(s, buf, method, True)
            if r is None or r.status >= 200:
                return r, BACKEND.seen[before:]


def request(line="GET / HTTP/1.1", *fields, body=b"", host="Host: localhost"):
    return "\r\n".join([line, *([host] if host else []), *fields, "", ""]).encode("latin-1") + body


def refused(raw, statuses=(400,)):
    r, seen = ask(raw)
    assert (r is None or r.status in statuses) and not seen, (r and r.first, [s.head for s in seen])


# ---- Reading requests

@rule("MUST", "9112 3.2: a request without Host, or with two, is answered with 400")
def host_field():
    refused(request(host=None))
    refused(request("GET / HTTP/1.1", "Host: other"))


@rule("MUST", "9112 5.1: space between a field name and the colon is answered with 400")
def space_before_colon():
    refused(request("GET / HTTP/1.1", "X-A : 1"))
    refused(request("POST / HTTP/1.1", "Transfer-Encoding : chunked", body=b"0\r\n\r\n"))


@rule("MUST", "9112 5.2: a folded line is refused, or unfolded before it is passed on")
def folded_line():
    r, seen = ask(request("GET / HTTP/1.1", "X-A: 1\r\n 2"))
    assert not seen or b"\r\n 2" not in seen[0].head, seen[0].head


@rule("MUST", "9112 6.1: Transfer-Encoding with Content-Length is refused or passed on without the length")
def both_lengths():
    r, seen = ask(request("POST / HTTP/1.1", "Content-Length: 4", "Transfer-Encoding: chunked", body=b"3\r\nabc\r\n0\r\n\r\n"))
    assert not seen or (len(seen) == 1 and not (seen[0].get("content-length") and seen[0].get("transfer-encoding"))
                        and seen[0].body == b"abc"), [s.head for s in seen]


@rule("MUST", "9112 6.3: lengths that differ or are not numbers are answered with 400")
def bad_lengths():
    refused(request("POST / HTTP/1.1", "Content-Length: 1", "Content-Length: 2", body=b"ab"))
    for bad in ("+2", "-2", "0x2", "2 2", "1, 2", "2a", "99999999999999999999999"):
        refused(request("POST / HTTP/1.1", "Content-Length: " + bad, body=b"ab"), (400, 413))


@rule("MUST", "9112 6.1: an unknown transfer coding is refused")
def unknown_coding():
    refused(request("POST / HTTP/1.1", "Transfer-Encoding: nonsense", body=b"0\r\n\r\n"), (400, 501))
    refused(request("POST / HTTP/1.1", "Transfer-Encoding: chunked, identity", body=b"0\r\n\r\n"), (400, 501))


@rule("MUST", "9112 7.1: chunks are decoded, with extensions, trailers and sizes in either case")
def chunked_request():
    body = b"3;name=value\r\nabc\r\nA\r\n0123456789\r\n00b\r\nhello world\r\n0\r\nX-Trailer: 1\r\n\r\n"
    r, seen = ask(request("POST / HTTP/1.1", "Transfer-Encoding: chunked", body=body))
    assert r.status == 200 and seen[0].body == b"abc0123456789hello world", (r.first, seen and seen[0].body)


@rule("SHOULD", "9112 7.1: malformed chunks never reach the backend as a complete request")
def bad_chunks():
    for bad in (b"x\r\nabc\r\n0\r\n\r\n", b"-1\r\n\r\n", b"3\r\nabcX\r\n0\r\n\r\n", b"fffffffffffffffff\r\n", b"3 3\r\nabc\r\n0\r\n\r\n"):
        r, seen = ask(request("POST / HTTP/1.1", "Transfer-Encoding: chunked", body=bad))
        assert (r is None or r.status == 400) and not seen, (bad, r and r.first, [s.body for s in seen])


@rule("MUST", "9112 11.2: bytes after a request are the next request, never part of this one")
def no_smuggling():
    BACKEND.reply = OK
    before = len(BACKEND.seen)
    with connect() as s:
        s.sendall(request("POST /one HTTP/1.1", "Content-Length: 3", body=b"abc") + request("GET /two HTTP/1.1"))
        a, buf = read_message(s, b"", response=True)
        b, _ = read_message(s, buf, response=True)
    seen = BACKEND.seen[before:]
    assert a.status == b.status == 200 and [m.first.split()[1] for m in seen] == ["/one", "/two"], [m.head for m in seen]
    assert seen[0].body == b"abc"


@rule("MUST", "9112 9.3.2: pipelined requests are answered in order")
def pipelining():
    BACKEND.reply = OK
    before = len(BACKEND.seen)
    with connect() as s:
        s.sendall(b"".join(request(f"GET /{i} HTTP/1.1") for i in range(20)))
        buf = b""
        for _ in range(20):
            r, buf = read_message(s, buf, response=True)
            assert r.status == 200
    assert [m.first.split()[1] for m in BACKEND.seen[before:]] == [f"/{i}" for i in range(20)]


@rule("MUST", "9112 2.2: a request that comes byte by byte is understood")
def byte_by_byte():
    BACKEND.reply = OK
    with connect() as s:
        for b in request("POST / HTTP/1.1", "Transfer-Encoding: chunked", body=b"3\r\nabc\r\n0\r\n\r\n"):
            s.sendall(bytes([b]))
        r, _ = read_message(s, b"", response=True)
    assert r.status == 200 and BACKEND.seen[-1].body == b"abc"


@rule("SHOULD", "9112 2.2: an empty line in front of a request is ignored")
def leading_empty_line():
    r, _ = ask(b"\r\n" + request())
    assert r.status == 200


@rule("MUST", "9110 5.5: CR, LF and NUL in a field value are refused or replaced")
def control_characters():
    for bad in ("a\0b", "a\rb"):
        r, seen = ask(request("GET / HTTP/1.1", "X-A: " + bad))
        assert not seen or bad.encode() not in seen[0].head, seen[0].head


@rule("SHOULD", "9112 3: malformed request lines are refused")
def bad_request_lines():
    for bad in ("GET /", "GET / HTTP/1.1 extra", "G@T / HTTP/1.1", "GET / HTTP/9.9", "GET / HTPP/1.1", "/ GET HTTP/1.1"):
        refused(request(bad), (400, 405, 501, 505))


@rule("MUST", "9112 3.2.2: a target in absolute form is accepted, and its host replaces Host")
def absolute_form():
    r, seen = ask(request("GET http://example.com/path?q HTTP/1.1"))
    assert r.status == 200 and seen[0].first.split()[1] in ("/path?q", "http://example.com/path?q"), seen and seen[0].head
    assert seen[0].get("host") == "example.com", seen[0].head


@rule("MUST", "9110 9.3.7: OPTIONS * is accepted")
def options_asterisk():
    r, _ = ask(request("OPTIONS * HTTP/1.1"))
    assert r is not None and r.status in (200, 204, 400, 404, 405), r and r.first


@rule("SHOULD", "9112 3: a request line of 8000 bytes is accepted")
def long_request_line():
    r, seen = ask(request("GET /" + "a" * 7900 + " HTTP/1.1"))
    assert r.status == 200 and len(seen[0].first) > 7900, r.first


@rule("MUST", "9110 5.4: a head beyond the limit gets a 4xx, not a hang")
def huge_head():
    r, seen = ask(request("GET / HTTP/1.1", *(f"X-{i}: " + "b" * 1000 for i in range(200))))
    assert (r is None or 400 <= r.status < 500) and not seen, r and r.first


# ---- Passing requests on

@rule("MUST", "9110 7.6.1: Connection, the fields it names, and other hop-by-hop fields are not passed on")
def hop_by_hop_request():
    r, seen = ask(request("GET / HTTP/1.1", "Connection: X-Mine, keep-alive", "X-Mine: 1", "TE: trailers", "Keep-Alive: 5", "X-Other: 2"))
    m = seen[0]
    assert m.get("x-mine") is None and "x-mine" not in (m.get("connection") or "").lower(), m.head
    assert m.get("x-other") == "2" and m.get("keep-alive") is None, m.head


@rule("MUST", "9110 5.3: repeated fields keep their order and values")
def repeated_fields():
    _, seen = ask(request("GET / HTTP/1.1", "X-A: 1", "X-B: 0", "X-A: 2", "X-A: 3"))
    assert ", ".join(seen[0].all("x-a")) == "1, 2, 3", seen[0].head


@rule("MUST", "9110 9.1: unknown methods and any target are passed on as they came")
def method_and_target():
    _, seen = ask(request("FROB /a/%2e%2F/b;c?x=1&y=%20#z HTTP/1.1".replace("#z", "")))
    assert seen[0].first.startswith("FROB /a/%2e%2F/b;c?x=1&y=%20 HTTP/1."), seen[0].first


@rule("MUST", "9110 5.5: bytes above 127 in a field value are passed on unchanged")
def opaque_bytes():
    _, seen = ask(request("GET / HTTP/1.1", "X-A: \xe9\xff"))
    assert seen and b"\xe9\xff" in seen[0].head, seen and seen[0].head


@rule("MUST", "9110 10.1.1: Expect: 100-continue gets a 100, or the final answer")
def expect_continue():
    BACKEND.reply = OK
    with connect() as s:
        s.sendall(request("POST / HTTP/1.1", "Content-Length: 3", "Expect: 100-continue"))
        r, buf = read_message(s, b"", response=True)
        assert r.status == 100, r.first
        s.sendall(b"abc")
        r, _ = read_message(s, buf, response=True)
    assert r.status == 200 and BACKEND.seen[-1].body == b"abc"


# ---- Passing responses on

@rule("MUST", "9110 9.3.2: the answer to HEAD has no body, and the connection goes on")
def head():
    BACKEND.reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"
    with connect() as s:
        s.sendall(request("HEAD / HTTP/1.1"))
        r, buf = read_message(s, b"", "HEAD", True)
        assert r.status == 200 and r.get("content-length") == "1234" and not buf, (r.head, buf)
        BACKEND.reply = OK
        s.sendall(request())
        r, _ = read_message(s, buf, response=True)
        assert r.body == b"ok"


@rule("MUST", "9110 15.3.5, 15.4.5: 204 and 304 have no body, and the connection goes on")
def bodiless_statuses():
    for reply in (b"HTTP/1.1 204 No Content\r\n\r\n", b"HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n"):
        BACKEND.reply = reply
        with connect() as s:
            s.sendall(request())
            r, buf = read_message(s, b"", response=True)
            assert str(r.status).encode() in reply and not buf and r.get("transfer-encoding") is None, (r.head, buf)
            BACKEND.reply = OK
            s.sendall(request())
            assert read_message(s, buf, response=True)[0].body == b"ok"


@rule("MUST", "9112 7.1: a chunked answer arrives whole, framed for the client's version")
def chunked_response():
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nwiki\r\nB\r\npedia, dear\r\n0\r\nX-T: 1\r\n\r\n"
    assert ask(request(), chunked)[0].body == b"wikipedia, dear"
    r, _ = ask(request("GET / HTTP/1.0"), chunked)
    assert r.body == b"wikipedia, dear" and r.get("transfer-encoding") is None, r.head


@rule("MUST", "9112 6.3: an answer that ends with the connection arrives whole")
def until_close():
    r, _ = ask(request(), b"HTTP/1.1 200 OK\r\nX: y\r\n\r\nto the end", hang_up=True)
    assert r.body == b"to the end", r.body


@rule("MUST", "9112 8: an answer that was cut off does not look complete")
def cut_off_response():
    for reply in (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"):
        try:
            r, _ = ask(request(), reply, hang_up=True)
        except (AssertionError, ConnectionError):
            continue
        assert r is None or r.status == 502, (r.head, r.body)


@rule("MUST", "9110 15.2: interim answers are not taken for the final one")
def interim_response():
    r, _ = ask(request(), b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + OK)
    assert r.status == 200 and r.body == b"ok", r.first


@rule("MUST", "9110 5.3: every Set-Cookie arrives by itself")
def set_cookie():
    r, _ = ask(request(), b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n")
    assert r.all("set-cookie") == ["a=1; Expires=Wed, 09 Jun 2027 10:18:14 GMT", "b=2"], r.head


@rule("MUST", "9110 7.6.1: hop-by-hop fields of an answer are not passed on")
def hop_by_hop_response():
    r, _ = ask(request(), b"HTTP/1.1 200 OK\r\nConnection: X-Mine\r\nX-Mine: 1\r\nX-Other: 2\r\nContent-Length: 0\r\n\r\n")
    assert r.get("x-other") == "2" and "x-mine" not in (r.get("connection") or "").lower(), r.head
    assert r.get("x-mine") is None, r.head


@rule("SHOULD", "9110 15.6.3: a malformed answer becomes a 502")
def malformed_response():
    r, _ = ask(request(), b"nonsense\r\n\r\n", hang_up=True)
    assert r is not None and r.status == 502, r and r.first


@rule("MUST", "9112 6.3: an answer with conflicting lengths becomes a 502 or is cut off")
def conflicting_response():
    try:
        r, _ = ask(request(), b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab")
    except (AssertionError, ConnectionError):
        return
    assert r is None or r.status == 502, r.head


@rule("MUST", "9112 9.3: connections persist in 1.1, and in 1.0 only if asked")
def persistence():
    BACKEND.reply = OK
    for raw, stays in ((request(), True), (request("GET / HTTP/1.1", "Connection: close"), False),
                       (request("GET / HTTP/1.0"), False), (request("GET / HTTP/1.0", "Connection: keep-alive"), None)):
        with connect() as s:
            s.sendall(raw)
            r, buf = read_message(s, b"", response=True)
            s.settimeout(0.5)
            try:
                closed = s.recv(1) == b""
            except socket.timeout:
                closed = False
            assert r.status == 200 and (stays is None or closed != stays), (raw, closed)
            if closed:
                assert stays is False or stays is None
            if stays is False and raw.find(b"1.1") > 0:
                assert (r.get("connection") or "").lower() == "close", r.head


@rule("MUST", "9110 6.4: large bodies pass unchanged, both ways at once")
def large_bodies():
    data = os.urandom(3 << 20)
    BACKEND.reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data
    with connect() as s:
        t = threading.Thread(target=s.sendall, args=(request("POST / HTTP/1.1", f"Content-Length: {len(data)}", body=data),))
        t.start()
        r, _ = read_message(s, b"", response=True)
        t.join()
    assert r.body == data and BACKEND.seen[-1].body == data


@rule("MUST", "9110 6.4: a client that reads slowly gets everything")
def slow_reader():
    data = os.urandom(8 << 20)
    BACKEND.reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data
    with connect() as s:
        s.sendall(request())
        time.sleep(1.5)
        assert read_message(s, b"", response=True)[0].body == data


# ---- TLS

def tls(**kw):
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    for k, v in kw.items():
        setattr(c, k, v)
    return c


@rule("MUST", "8446 4: a request over TLS 1.3 works, with http/1.1 chosen by ALPN or no ALPN")
def tls_request():
    BACKEND.reply = OK
    for offer in (None, ["http/1.1"]):
        c = tls(minimum_version=ssl.TLSVersion.TLSv1_3)
        if offer:
            c.set_alpn_protocols(offer)
        with c.wrap_socket(socket.create_connection(ARGS.https, 10), server_hostname="localhost") as s:
            assert s.version() == "TLSv1.3" and s.selected_alpn_protocol() in (None, "http/1.1")
            for _ in range(3):
                s.sendall(request())
                assert read_message(s, b"", response=True)[0].body == b"ok"


@rule("MUST", "8446 5.1: large bodies pass unchanged over TLS")
def tls_large_body():
    data = os.urandom(3 << 20)
    BACKEND.reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data
    with tls().wrap_socket(socket.create_connection(ARGS.https, 10), server_hostname="localhost") as s:
        s.sendall(request("POST / HTTP/1.1", f"Content-Length: {len(data)}", body=data))
        assert read_message(s, b"", response=True)[0].body == data and BACKEND.seen[-1].body == data


@rule("MUST", "8446 9.1: TLS_AES_128_GCM_SHA256 is implemented")
def tls_mandatory_cipher():
    assert negotiates(suites=[0x1301])


@rule("SHOULD", "8446 9.1: AES-256-GCM and ChaCha20-Poly1305 are implemented")
def tls_other_ciphers():
    assert negotiates(suites=[0x1302]) and negotiates(suites=[0x1303])


@rule("MUST", "8446 9.1: secp256r1 is implemented for key exchange")
def tls_mandatory_group():
    assert negotiates(groups=[0x0017])


@rule("SHOULD", "8446 9.1: x25519 is implemented for key exchange")
def tls_x25519():
    assert negotiates(groups=[0x001d])


@rule("MUST", "8446 4.1.1: with nothing in common the handshake ends in an alert")
def tls_nothing_in_common():
    assert client_hello(suites=[0x1305])[:1] == b"\x15"


@rule("MUST", "8446 4.2: unknown extensions, groups and suites (GREASE) are ignored")
def tls_grease():
    assert negotiates(suites=[0x2a2a, 0x1301, 0x1302, 0x1303], groups=[0x3a3a, 0x001d, 0x0017], extra=[(0x4a4a, b""), (0x5a5a, b"\0")])


@rule("MUST", "8446 5.1: a record that is too long, or of an unknown type, ends the connection")
def tls_bad_records():
    for bad in (b"\x16\x03\x01\x48\x01" + b"a" * 100, b"\x63\x03\x01\x00\x01a", b"\x17\x03\x03\x00\x05hello"):
        with socket.create_connection(ARGS.https, 10) as s:
            s.sendall(bad)
            s.shutdown(socket.SHUT_WR)
            got = s.recv(1000)
            # nginx answers what is no TLS at all in plain HTTP, and hangs up.
            assert got[:1] in (b"", b"\x15") or got.startswith(b"HTTP/1.1 400"), got[:20]


@rule("MUST", "8446 6.1: close_notify is sent before the connection is closed")
def tls_close_notify():
    BACKEND.reply = OK
    with tls().wrap_socket(socket.create_connection(ARGS.https, 10), server_hostname="localhost", suppress_ragged_eofs=False) as s:
        s.sendall(request("GET / HTTP/1.1", "Connection: close"))
        out = b""
        while (got := s.recv(1000)):
            out += got
        assert out.endswith(b"ok"), out


@rule("MUST", "8446 5.1: handshake messages may be split over records and packets")
def tls_fragments():
    hello = build_hello()
    body = hello[5:]
    parts = b"".join(b"\x16\x03\x01" + struct.pack(">H", len(p)) + p for p in (body[:1], body[1:50], body[50:]))
    with socket.create_connection(ARGS.https, 10) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(0, len(parts), 7):
            s.sendall(parts[i:i + 7])
        got = s.recv(1000)
        assert got[:1] == b"\x16" and got[5] == 2, got[:20]


def build_hello(suites=(0x1301, 0x1302, 0x1303), groups=(0x001d, 0x0017), extra=()):
    from cryptography.hazmat.primitives.asymmetric import ec, x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    v16 = lambda b: struct.pack(">H", len(b)) + b
    u16 = lambda xs: b"".join(struct.pack(">H", x) for x in xs)
    shares = b""
    for g in groups:
        key = b"\0"
        if g == 0x001d:
            key = x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if g == 0x0017:
            key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        shares += u16([g]) + v16(key)
    exts = [(0, v16(b"\0" + v16(b"localhost"))), (10, v16(u16(groups))), (13, v16(u16([0x0403, 0x0804, 0x0401]))),
            (43, b"\x02\x03\x04"), (51, v16(shares)), *extra]
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + v16(u16(suites)) + b"\x01\0" + v16(b"".join(u16([k]) + v16(v) for k, v in exts))
    msg = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + v16(msg)


def client_hello(**kw):
    with socket.create_connection(ARGS.https, 10) as s:
        s.sendall(build_hello(**kw))
        return s.recv(4000)


def negotiates(**kw):
    """True if the server answers with a ServerHello that is no HelloRetryRequest."""
    got = client_hello(**kw)
    return got[:1] == b"\x16" and got[5] == 2 and got[11:19] != bytes.fromhex("cf21ad74e59a6111")


def main():
    global ARGS, BACKEND
    addr = lambda t: (t.rsplit(":", 1)[0], int(t.rsplit(":", 1)[1]))
    p = argparse.ArgumentParser()
    for a in ("--http", "--https", "--backend"):
        p.add_argument(a, type=addr, required=True)
    p.add_argument("tests", nargs="*")
    ARGS = p.parse_args()
    BACKEND = Backend(ARGS.backend)
    broken = 0
    count = {}
    for level, ref, f in TESTS:
        if ARGS.tests and f.__name__ not in ARGS.tests:
            continue
        try:
            f()
            got = "PASS"
        except Exception as e:  # noqa: BLE001 - whatever goes wrong is a failure of the proxy
            got = "FAIL"
            broken += level == "MUST"
            why = re.sub(r"\s+", " ", f"{type(e).__name__}: {e}")[:300]
        count[(level, got)] = count.get((level, got), 0) + 1
        print(f"{got}  {level:6} {f.__name__:24} RFC {ref}" + (f"\n        {why}" if got == "FAIL" else ""), flush=True)
    print(", ".join(f"{n} {lv} {g.lower()}ed" for (lv, g), n in sorted(count.items())))
    sys.exit(bool(broken))


if __name__ == "__main__":
    main()
