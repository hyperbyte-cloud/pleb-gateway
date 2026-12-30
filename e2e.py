"""End-to-end tests with real clients: python3 e2e.py [tls|client|proxy|gateway|http2] [test ...]. Needs testdata.py run first."""
import collections
import concurrent.futures
import datetime
import hashlib
import zlib
import gzip
import base64
import socketserver
import http.client
import http.server
import json
import os
import pathlib
import random
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import tempfile
import time
import traceback
import warnings

DIR = pathlib.Path(__file__).parent
DATA = DIR / "testdata"
PLEB = os.environ.get("PLEB", os.path.expanduser("~/.local/bin/pleb"))
# A folder with programs that are built already, for testing exactly what will be released.
BUILT = os.environ.get("BUILT")
TESTS = {"tls": [], "client": [], "proxy": [], "gateway": [], "http2": []}


class Skip(Exception):
    pass


def test(group):
    def add(f):
        TESTS[group].append(f)
        return f
    return add


def build(name):
    """Builds bin/<name>. Without the cache, so that a build depends on nothing else."""
    (DIR / "bin").mkdir(exist_ok=True)
    out = DIR / "bin" / name
    if BUILT:
        shutil.copy(pathlib.Path(BUILT) / name, out)
        out.chmod(0o755)
        return out
    subprocess.run([PLEB, "build", f"{name}.pleb", "-O2", "--no-cache", "-o", str(out)], cwd=DIR, check=True)
    return out


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listens on {port}")


def context(alpn=None):
    c = ssl.create_default_context(cafile=str(DATA / "ca.pem"))
    if alpn:
        c.set_alpn_protocols(alpn)
    return c


def connect(port, host="localhost", alpn=None):
    s = socket.create_connection(("127.0.0.1", port), 10)
    return context(alpn).wrap_socket(s, server_hostname=host)


def read_exactly(s, n):
    out = b""
    while len(out) < n:
        got = s.recv(min(65536, n - len(out)))
        assert got, f"closed after {len(out)} of {n} bytes"
        out += got
    return out


# ---- The TLS client, against OpenSSL ----

class Server:
    """An openssl s_server that shows a page."""

    def __init__(self, chain, *options):
        self.port = free_port()
        file = DATA / f"chain-{chain}"
        self.proc = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{self.port}", "-cert", f"{file}.pem", "-cert_chain", f"{file}.pem",
                                      "-key", f"{file}.key.pem", "-www", *options],
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(200):
            if f":{self.port:04X} 00000000:0000 0A" in pathlib.Path("/proc/net/tcp").read_text():
                return
            time.sleep(0.02)
        raise RuntimeError("openssl s_server doesn't start")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proc.kill()
        self.proc.communicate()


def tls_get(port, name="api.test", roots="roots.pem"):
    r = subprocess.run([DIR / "bin" / "tls_get", str(port), name, DATA / roots], capture_output=True, timeout=20)
    return r.stdout.decode() if r.returncode == 0 else "failed: " + r.stderr.decode()


@test("client")
def trusts_the_right_ones():
    for chain in ("ec", "rsa", "ec-middle", "rsa-middle", "ec-both", "rsa-both", "rsa-sha384", "rsa-sha512", "mixed", "alone", "p384", "p384-middle", "p384-sha384", "p384-sha512", "small"):
        with Server(chain) as s:
            for name in ("api.test", "API.test", "x.some.test", "10.96.0.1", "fd00::1", "fd00:0:0::0:1"):
                got = tls_get(s.port, name)
                assert "200 ok" in got and "TLSv1.3" in got, (chain, name, got)
            for name in ("some.test", "a.b.some.test", "test", "10.96.0.2", "fd00::2", "127.0.0.1"):
                assert f"not for {name}" in tls_get(s.port, name), (chain, name)


@test("client")
def trusts_nobody_else():
    for kind in ("ec", "rsa", "p384"):
        for chain, why in {"gap": "no trusted", "expired": "expired", "early": "not valid yet", "usage": "not for servers", "forged": "no trusted",
                           "deep": "no trusted", "weak": "no trusted", "strange": "not for servers", "false": "no trusted"}.items():
            with Server(f"{kind}-{chain}") as s:
                got = tls_get(s.port)
                assert got.startswith("failed") and why in got, (kind, chain, got)
    with Server("ec") as s:
        assert "no trusted" in tls_get(s.port, roots="ca.pem")


@test("client")
def every_cipher_group_and_question():
    for cipher in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
        for group in ("X25519", "P-256"):
            for more in ((), ("-verify", "1")):
                with Server("rsa", "-ciphersuites", cipher, "-groups", group, *more) as s:
                    got = tls_get(s.port)
                    assert cipher in got, (cipher, group, more, got)
    for options, why in ((("-ciphersuites", "TLS_AES_256_GCM_SHA384"), "alert 40"), (("-groups", "P-384"), "alert 40"), (("-tls1_2",), "alert 70")):
        with Server("ec", *options) as s:
            got = tls_get(s.port)
            assert got.startswith("failed") and why in got, (options, got)


@test("client")
def pieces_and_damaged_answers():
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(DATA / "chain-ec.pem", DATA / "chain-ec.key.pem")
    for whole in (True, False):
        with socket.create_server(("127.0.0.1", 0)) as door:
            run = subprocess.Popen([DIR / "bin" / "tls_get", str(door.getsockname()[1]), "api.test", DATA / "roots.pem"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            raw = door.accept()[0]
            with c.wrap_socket(raw, server_side=True) as conn:
                assert conn.recv(100).startswith(b"GET / ")
                sizes = [1, 2, 16384, 16385, 100000, 3]
                for n in sizes:
                    conn.sendall(b"x" * n)
                    time.sleep(0.02)
                if whole:
                    conn.settimeout(0.5)
                    try:
                        conn.unwrap()
                    except OSError:
                        pass
        out, why = run.communicate(timeout=10)
        # Without a goodbye, somebody may have cut the answer short.
        assert (out.strip() == b"x" * sum(sizes)) if whole else (out == b"" and b"closed the connection" in why), (len(out), why)
    rnd = random.Random(7)
    with Server("ec") as s:
        for _ in range(150):
            # A server in between that damages one byte.
            port, at = free_port(), rnd.randrange(1300)
            door = socket.create_server(("127.0.0.1", port))

            def between():
                a, _ = door.accept()
                b = socket.create_connection(("127.0.0.1", s.port))
                seen = 0
                with a, b:
                    while True:
                        for side in select.select([a, b], [], [], 5)[0] or [None]:
                            data = bytearray(side.recv(65536)) if side else b""
                            if not data:
                                return
                            if side is b:
                                if seen <= at < seen + len(data):
                                    data[at - seen] ^= 1 << rnd.randrange(8)
                                seen += len(data)
                            (b if side is a else a).sendall(data)

            t = threading.Thread(target=lambda: suppress(between), daemon=True)
            t.start()
            got = tls_get(port)
            door.close()
            assert got.startswith("failed: ") and "Pleb" not in got or at >= 1000, (at, got)


def suppress(f):
    try:
        f()
    except OSError:
        pass


# ---- TLS, against tls_echo ----

ECHO = None


def echo_port():
    global ECHO
    if ECHO is None:
        port = free_port()
        ECHO = (port, subprocess.Popen([DIR / "bin" / "tls_echo", str(port)], cwd=DIR))
        wait_for(port)
    assert ECHO[1].poll() is None, "tls_echo died"
    return ECHO[0]


def served_name(host, **kw):
    with connect(echo_port(), host, **kw) as s:
        return s.getpeercert()["subject"][0][0][1]


@test("tls")
def verified_echo():
    with connect(echo_port()) as s:
        assert s.version() == "TLSv1.3", s.version()
        s.sendall(b"hello")
        assert read_exactly(s, 5) == b"hello"


@test("tls")
def sni_picks_the_certificate():
    assert served_name("a.test") == "a.test"
    assert served_name("A.TEST") == "a.test"
    assert served_name("y.wild.test") == "*.wild.test"
    assert served_name("x.wild.test") == "x.wild.test"


@test("tls")
def unknown_or_no_sni_gets_the_first_certificate():
    c = context()
    c.check_hostname = False
    for host in ("nowhere.test", "deep.y.wild.test", None):
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as raw:
            with c.wrap_socket(raw, server_hostname=host) as s:
                assert s.getpeercert()["subject"][0][0][1] == "localhost"


@test("tls")
def rsa_certificates():
    assert served_name("rsa.test") == "rsa.test"
    assert served_name("rsa3072.test") == "rsa3072.test"
    out = s_client("-servername", "both.test", "-sigalgs", "rsa_pss_rsae_sha256", hold=0.2)
    assert "RSA-PSS" in out or "rsa_pss" in out.lower(), out
    out = s_client("-servername", "both.test", "-sigalgs", "ecdsa_secp256r1_sha256", hold=0.2)
    assert "ECDSA" in out or "ecdsa" in out, out
    out = s_client("-sigalgs", "rsa_pss_rsae_sha384", hold=0.2)
    assert "alert number 40" in out, out


@test("tls")
def alpn():
    for offer, want in ((["h2", "http/1.1"], "http/1.1"), (["http/1.1"], "http/1.1"), (None, None)):
        with connect(echo_port(), alpn=offer) as s:
            assert s.selected_alpn_protocol() == want
    out = s_client("-alpn", "h2", hold=0.2)
    assert "alert number 120" in out, out  # no_application_protocol


@test("tls")
def tls12_is_refused_by_name():
    c = context()
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as raw:
            c.wrap_socket(raw, server_hostname="localhost")
        raise AssertionError("TLS 1.2 was accepted")
    except ssl.SSLError as e:
        assert "protocol version" in str(e).lower().replace("_", " "), e


def handshake_with(split):
    """Handshakes with the client's bytes passed through split(first_flight) -> chunks to send."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context().wrap_bio(inc, out, server_hostname="localhost")
    raw = socket.create_connection(("127.0.0.1", echo_port()), 10)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    first = True
    while True:
        try:
            tls.do_handshake()
            done = True
        except ssl.SSLWantReadError:
            done = False
        data = out.read()
        for chunk in split(data) if first else [data]:
            raw.sendall(chunk)
        first = False
        if done:
            break
        got = raw.recv(65536)
        assert got, "closed during the handshake"
        inc.write(got)
    tls.write(b"ping")
    raw.sendall(out.read())
    while True:
        try:
            assert tls.read(4) == b"ping"
            raw.close()
            return
        except ssl.SSLWantReadError:
            inc.write(raw.recv(65536))


@test("tls")
def hello_one_byte_at_a_time():
    handshake_with(lambda d: [d[i:i + 1] for i in range(len(d))])


@test("tls")
def hello_split_across_records():
    def split(d):
        body = d[5:]
        parts = [body[:1], body[1:3], body[3:100], body[100:]]
        return [b"".join(b"\x16\x03\x01" + len(p).to_bytes(2, "big") + p for p in parts)]
    handshake_with(split)


def s_client(*args, stdin=b"", timeout=20, hold=1.0):
    p = subprocess.Popen(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{echo_port()}", "-CAfile", str(DATA / "ca.pem"),
         "-servername", "localhost", "-verify_return_error", *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for line in stdin.splitlines(True):
        time.sleep(hold)
        p.stdin.write(line)
        p.stdin.flush()
    time.sleep(hold)
    return p.communicate(timeout=timeout)[0].decode(errors="replace")


@test("tls")
def every_cipher_and_group():
    for cipher in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
        for group, name in (("X25519", "X25519"), ("P-256", "prime256v1")):
            out = s_client("-groups", group, "-ciphersuites", cipher, stdin=b"over this\nand K\nK\nand after\n", hold=0.3)
            assert f"Cipher is {cipher}" in out and f"{name}, 25" in out and "Verify return code: 0" in out, out
            assert out.count("over this") == 1 and "and after" in out, out


@test("tls")
def hello_retry_request():
    # The client sends a key share for the first group only.
    for groups in ("P-384:X25519", "P-384:P-256"):
        out = s_client("-groups", groups, stdin=b"over retry\n")
        assert "Verify return code: 0" in out and out.count("over retry") == 1, out


@test("tls")
def nothing_in_common():
    for args in (("-groups", "P-384"), ("-ciphersuites", "TLS_AES_256_GCM_SHA384")):
        out = s_client(*args, hold=0.2)
        assert "handshake failure" in out, out


@test("tls")
def key_update():
    out = s_client(stdin=b"K\nafter update\nK\nand again\n")
    assert "KEYUPDATE" in out and "after update" in out and "and again" in out, out


@test("tls")
def a_megabyte_survives():
    data = os.urandom(1 << 20)
    with connect(echo_port()) as s:
        # In step, as Python can't read and write one TLS socket from two threads.
        for at in range(0, len(data), 50000):
            piece = data[at:at + 50000]
            s.sendall(piece)
            assert read_exactly(s, len(piece)) == piece


@test("tls")
def closes_cleanly():
    s = connect(echo_port())
    s.sendall(b"x")
    assert read_exactly(s, 1) == b"x"
    s.unwrap().close()  # Fails unless the server answers with close_notify.


@test("tls")
def keeps_serving_after_garbage():
    for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\x00" * 100, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00", os.urandom(500)):
        with socket.create_connection(("127.0.0.1", echo_port()), 10) as s:
            s.sendall(junk)
            got = s.recv(100)
            assert got[:3] == b"\x15\x03\x03", got
    verified_echo()


@test("tls")
def curl_verifies():
    # The echo server sends the request back, which curl reads as an HTTP/0.9 answer.
    out = subprocess.run(
        ["curl", "-sS", "-m", "10", "--http0.9", "--cacert", str(DATA / "ca.pem"), "--resolve",
         f"a.test:{echo_port()}:127.0.0.1", f"https://a.test:{echo_port()}/from-curl", "-w", "%{ssl_verify_result}",
         "-m", "3"], capture_output=True, text=True)
    assert "GET /from-curl" in out.stdout, out


# ---- The load balancer, in front of a backend that does as the path says ----

LB = None
BIG = bytes(range(256)) * 20480  # 5 MB


class Backend:
    """Remembers what it got. Serves one request per connection, and closes it without a warning in the
    answer, unless told to keep them open."""

    def __init__(self, name, keep=False, port=0, host="127.0.0.1"):
        self.name, self.keep, self.seen, self.connections, self.closed = name, keep, [], 0, 0
        self.sick, self.early, self.tunnels = None, None, 0
        self.sock = socket.create_server((host, port), backlog=100, family=socket.AF_INET6 if ":" in host else socket.AF_INET)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            c, _ = self.sock.accept()
            self.connections += 1
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            with c, c.makefile("rb") as f:
                served = 0
                while self.answer(c, f, served) and self.keep:
                    served += 1
        except OSError:
            pass
        self.closed += 1

    def answer(self, c, f, served):
        line = f.readline().decode()
        if not line:
            return False
        method, target, _ = line.split(" ")
        headers = []
        while (h := f.readline().decode().rstrip("\r\n")):
            headers.append(tuple(h.split(": ", 1)) if ": " in h else (h.rstrip(": "), ""))
        get = {k.lower(): v for k, v in headers}
        if target == "/early":
            c.sendall(b"HTTP/1.1 413 Too Big\r\nContent-Length: 3\r\n\r\nbig")
            c.shutdown(socket.SHUT_WR)
            time.sleep(0.5)
            return False
        body = b""
        if "content-length" in get:
            body = f.read(int(get["content-length"]))
        elif get.get("transfer-encoding") == "chunked":
            while (n := int(f.readline() or b"-1", 16)):
                if n < 0:
                    return False  # Cut off.
                body += f.read(n)
                f.readline()
            f.readline()
        self.seen.append((method, target, headers, body))
        path = target.split("?")[0]
        if path == "/ws":
            if get.get("upgrade", "").lower() != "websocket" or get.get("connection", "").lower() != "upgrade":
                c.sendall(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 2\r\n\r\nno")
                return True
            time.sleep(0.2)
            self.early = select.select([c], [], [], 0)[0] != []
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\nhi")
            self.tunnels += 1
            while (data := f.read1(65536)):
                if data == b"bye":
                    c.sendall(b"farewell")
                    return False
                c.sendall(data)
            c.sendall(b"!")
            return False
        if path == "/unasked-101":
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            return False
        if path == "/101-to-h2c":
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
            return False
        if path == "/health":
            if self.sick == "hang":
                time.sleep(3)
            if self.sick:
                c.sendall(b"HTTP/1.1 500 Sick\r\nContent-Length: 0\r\n\r\n")
                return True
        if path == "/fails":
            c.sendall(b"HTTP/1.1 503 No\r\nContent-Length: %d\r\n\r\n" % len(self.name) + self.name.encode())
            return True
        if path == "/fails-on-a" and self.name == "a":
            c.sendall(b"HTTP/1.1 503 No\r\nContent-Length: 1\r\n\r\nx")
            return True
        if path == "/slow-on-a":
            time.sleep(1 if self.name == "a" else 0)
        if path == "/dribble":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
            for _ in range(20):
                c.sendall(b"x")
                time.sleep(0.1)
            return True
        if path in ("/slow", "/stuck"):
            time.sleep(2 if path == "/slow" else 30)
        if path == "/once" and served:
            return False  # Hangs up on a request that comes over a used connection.
        if path == "/extra":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" + b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil")
            return True
        if path == "/quits":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            return False  # Hangs up without having said so.
        if path == "/last":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            time.sleep(0.3)
            return False
        ok = b"HTTP/1.1 200 OK\r\n"
        if path == "/big":
            c.sendall(ok + b"Content-Length: %d\r\n\r\n" % len(BIG) + BIG)
        elif path == "/chunked":
            c.sendall(ok + b"Transfer-Encoding: chunked\r\n\r\n")
            for at in range(0, len(BIG), 100001):
                p = BIG[at:at + 100001]
                c.sendall(b"%x;ext=1\r\n" % len(p) + p + b"\r\n")
            c.sendall(b"0\r\nX-Trailer: 1\r\n\r\n")
        elif path == "/until-close":
            c.sendall(ok + b"\r\nto the end")
        elif path == "/dies":
            c.sendall(ok + b"Content-Length: 100\r\n\r\nonly this")
        elif path == "/dies-chunked":
            c.sendall(ok + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
        elif path == "/silent":
            time.sleep(4)
        elif path == "/nonsense":
            c.sendall(b"what?\r\n\r\n")
        elif path == "/hints":
            c.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + ok + b"Content-Length: 2\r\n\r\nok")
        elif path == "/empty":
            c.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        elif path == "/cookies":
            c.sendall(ok + b"Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 0\r\n\r\n")
        else:
            out = body or self.name.encode()
            head = ok + b"Content-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(out)
            c.sendall(head if method == "HEAD" else head + out)
        return path not in ("/until-close", "/dies", "/dies-chunked", "/silent", "/nonsense")


CERTIFICATES = [{"hosts": [h], "cert": str(DATA / f"{f}.pem"), "key": str(DATA / f"{f}.key.pem")}
                for f, h in (("default", "localhost"), ("a", "a.test"))]


def endpoint(port, weight=1):
    return {"address": f"127.0.0.1:{port}", "weight": weight}


def listeners(http_port, https_port):
    return [{"name": "web", "address": f"127.0.0.1:{http_port}"},
            {"name": "secure", "address": f"127.0.0.1:{https_port}", "protocol": "https"}]


class Balancer:
    def __init__(self, **timeouts):
        self.a, self.b = Backend("backend-a"), Backend("backend-b")
        self.keeper = Backend("keeper", keep=True)
        # Connecting to a listener with a full queue hangs.
        self.stalled = socket.socket()
        self.stalled.bind(("127.0.0.1", 0))
        self.stalled.listen(0)
        self.fill = []
        for _ in range(4):
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex(self.stalled.getsockname())
            self.fill.append(s)
        time.sleep(0.2)
        self.http, self.https, dead = free_port(), free_port(), free_port()
        web = [endpoint(self.a.port)]
        only_b = [endpoint(self.b.port)]
        services = {
            "a": web, "b": only_b, "keep": [endpoint(self.keeper.port)],
            "weights": [endpoint(self.a.port, 3), endpoint(self.b.port, 1)],
            "half-dead": [endpoint(dead, 9), endpoint(self.b.port, 1)],
            "stalled": [endpoint(self.stalled.getsockname()[1])], "dead": [endpoint(dead)]}
        hosts = [("localhost", "/", "a"), ("a.test", "/only", "b")]
        hosts += [(n + ".test", "/", n) for n in ("weights", "half-dead", "keep", "stalled", "dead")]
        conf = {
            "listeners": listeners(self.http, self.https), "certificates": CERTIFICATES, "log": {"access": "off"},
            "timeouts": {"connect_ms": 700, "head_ms": 1500, "idle_ms": 1000, "progress_ms": 1500} | timeouts,
            "services": {n: {"endpoints": e} for n, e in services.items()},
            "routes": [{"name": h, "hosts": [h], "rules": [{"matches": [{"path": p}], "backends": [{"service": n}]}]}
                       for h, p, n in hosts]}
        path = DIR / "bin" / "e2e.json"
        path.write_text(json.dumps(conf))
        self.proc = subprocess.Popen([DIR / "bin" / "main", "--config", str(path)])
        wait_for(self.http)
        wait_for(self.https)


def lb():
    global LB
    if LB is None:
        LB = Balancer()
    assert LB.proc.poll() is None, "the load balancer died"
    return LB


def client(scheme):
    if scheme == "http":
        return http.client.HTTPConnection("127.0.0.1", lb().http, timeout=10)
    c = http.client.HTTPSConnection("localhost", lb().https, timeout=10, context=context())
    return c


def both(f):
    def run():
        for scheme in ("http", "https"):
            f(scheme)
    run.__name__ = f.__name__
    return run


def ask(scheme, method, path, body=None, host="localhost", c=None, **kw):
    c = c or client(scheme)
    c.request(method, path, body=body, headers={"Host": host, **kw.pop("headers", {})}, **kw)
    r = c.getresponse()
    return r, r.read()


def raw(data, wait=5, host_port=None):
    """Sends bytes over plain HTTP and returns everything until the close."""
    with socket.create_connection(("127.0.0.1", lb().http), 10) as s:
        s.settimeout(wait)
        s.sendall(data)
        out = b""
        try:
            while (got := s.recv(65536)):
                out += got
        except socket.timeout:
            out += b"<still open>"
        return out


@test("proxy")
@both
def get_and_forwarded_headers(scheme):
    r, body = ask(scheme, "GET", "/hello?a=1", headers={"X-Mine": "1", "X-Forwarded-For": "6.6.6.6"})
    assert (r.status, body) == (200, b"backend-a"), (r.status, body)
    method, target, headers, _ = lb().a.seen[-1]
    assert (method, target) == ("GET", "/hello?a=1")
    assert ("X-Mine", "1") in headers and ("X-Forwarded-Proto", scheme) in headers, headers
    assert [v for k, v in headers if k.lower() == "x-forwarded-for"] == ["127.0.0.1"], headers


@test("proxy")
@both
def head_has_no_body(scheme):
    c = client(scheme)
    r, body = ask(scheme, "HEAD", "/", c=c)
    assert (r.status, body, r.getheader("Content-Length")) == (200, b"", "9")
    assert ask(scheme, "GET", "/", c=c)[1] == b"backend-a"


@test("proxy")
@both
def big_downloads(scheme):
    c = client(scheme)
    for path in ("/big", "/chunked"):
        r, body = ask(scheme, "GET", path, c=c)
        assert r.status == 200 and body == BIG, (path, len(body))


@test("proxy")
@both
def big_uploads(scheme):
    c = client(scheme)
    r, body = ask(scheme, "POST", "/", BIG, c=c)
    assert r.status == 200 and body == BIG, len(body)
    r, body = ask(scheme, "POST", "/", iter([BIG[:1000], BIG[1000:]]), c=c, encode_chunked=True,
                  headers={"Transfer-Encoding": "chunked"})
    assert r.status == 200 and body == BIG, len(body)


@test("proxy")
@both
def keeps_the_connection(scheme):
    c = client(scheme)
    c.connect()
    port = c.sock.getsockname()[1]
    for path in ("/", "/empty", "/hints", "/until-close", "/cookies", "/nowhere-special"):
        r, _ = ask(scheme, "GET", path, c=c)
        assert c.sock and c.sock.getsockname()[1] == port, path
        if path == "/cookies":
            assert r.headers.get_all("Set-Cookie") == ["a=1", "b=2"]


@test("proxy")
def pipelined_requests():
    out = raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n" * 3 + b"POST / HTTP/1.1\r\nHost: localhost\r\n"
              b"Content-Length: 2\r\n\r\nhiGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    assert out.count(b"HTTP/1.1 200 OK") == 5 and out.count(b"backend-a") == 4 and b"\r\n\r\nhi" in out, out


@test("proxy")
def http10():
    out = raw(b"GET /chunked HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = out.split(b"\r\n\r\n", 1)
    assert b"chunked" not in head.lower() and b"Connection: close" in head and body == BIG, head


@test("proxy")
def expect_100_continue():
    with socket.create_connection(("127.0.0.1", lb().http), 10) as s:
        s.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
        assert s.recv(100) == b"HTTP/1.1 100 Continue\r\n\r\n"
        s.sendall(b"hi")
        assert s.recv(1000).endswith(b"\r\n\r\nhi")


@test("proxy")
def weights():
    got = [ask("http", "GET", "/", host="weights.test")[1] for _ in range(400)]
    a = got.count(b"backend-a")
    assert a + got.count(b"backend-b") == 400 and 255 <= a <= 345, a  # 300, give or take five sigma.


def fresh_connections(paths, method="GET", **kw):
    """Asks for each path in turn over one client connection. Returns the bodies, and how many
    connections the backend saw."""
    c, before = client("http"), lb().keeper.connections
    bodies = [ask("http", method, p, host="keep.test", c=c, **kw)[1] for p in paths]
    return bodies, lb().keeper.connections - before


@test("proxy")
def backend_connections_are_reused():
    ask("http", "GET", "/last", host="keep.test")
    bodies, new = fresh_connections(["/", "/chunked", "/empty", "/hints", "/cookies"] * 6)
    assert new <= 1 and bodies[0] == b"keeper" and bodies[1] == BIG and bodies[3] == b"ok", new
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        before = lb().keeper.connections
        list(pool.map(lambda _: fresh_connections(["/"] * 10), range(20)))
        assert lb().keeper.connections - before <= 20  # 200 requests: every thread has its own, so one for each client at most.


@test("proxy")
def a_used_connection_that_dies_is_replaced():
    bodies, new = fresh_connections(["/", "/once", "/", "/once"])
    assert bodies == [b"keeper"] * 4 and new >= 2, (bodies, new)


@test("proxy")
def posts_are_never_sent_twice():
    # The backend hangs up on every used connection that this comes in on. Nobody can tell whether it acted on
    # the request, so the client hears of it.
    before = len(lb().keeper.seen)
    bodies, _ = fresh_connections(["/", "/once"] * 5, "POST", body=b"pay")
    assert len(bodies) == 10 and set(bodies) == {b"pay", b"502 Bad Gateway\r\n"}, bodies
    assert len(lb().keeper.seen) - before == 10, len(lb().keeper.seen) - before


@test("proxy")
def posts_avoid_connections_that_were_closed():
    c = client("http")
    for _ in range(5):
        assert ask("http", "POST", "/quits", host="keep.test", c=c, body=b"pay")[1] == b"ok"
        time.sleep(0.02)


@test("proxy")
def dirty_connections_are_not_reused():
    bodies, new = fresh_connections(["/extra", "/", "/extra", "/", "/last", "/"])
    assert bodies == [b"ok", b"keeper"] * 2 + [b"ok", b"keeper"], bodies


@test("proxy")
def a_dead_backend_is_skipped():
    for _ in range(20):
        r, body = ask("http", "GET", "/", host="half-dead.test")
        assert (r.status, body) == (200, b"backend-b")


@test("proxy")
@both
def failure_statuses(scheme):
    for host, path, want in (("nowhere.test", "/", 404), ("a.test", "/other", 404), ("dead.test", "/", 502),
                             ("localhost", "/nonsense", 502), ("localhost", "/silent", 504)):
        r, _ = ask(scheme, "GET", path, host=host)
        assert r.status == want, (host, path, r.status)


@test("proxy")
def ambiguous_requests_are_refused():
    before = len(lb().a.seen)
    for h in (b"Content-Length: 5\r\nTransfer-Encoding: chunked", b"Content-Length: 5\r\nContent-Length: 6",
              b"Transfer-Encoding : chunked", b"X: a\r\n Transfer-Encoding: chunked"):
        out = raw(b"POST / HTTP/1.1\r\nHost: localhost\r\n" + h + b"\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert out.startswith(b"HTTP/1.1 400 ") and out.count(b"HTTP/1.1") == 1, out
    assert raw(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n").startswith(b"HTTP/1.1 501 ")
    assert raw(b"GET / HTTP/1.1\r\nHost: localhost\r\nX: " + b"a" * 70000 + b"\r\n\r\n").startswith(b"HTTP/1.1 431 ")
    assert raw(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").startswith(b"HTTP/1.1 400 ")
    assert len(lb().a.seen) == before, lb().a.seen[before:]


@test("proxy")
@both
def a_backend_that_dies_is_noticed(scheme):
    for path in ("/dies", "/dies-chunked"):
        try:
            _, body = ask(scheme, "GET", path)
            raise AssertionError(f"{path} looked complete: {body}")
        except (http.client.IncompleteRead, ssl.SSLError, ConnectionError):
            pass


@test("proxy")
def an_early_answer_gets_through():
    # The backend answers and never reads the body.
    out = raw(b"POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50000000\r\n\r\n" + b"x" * 100000)
    assert out.startswith(b"HTTP/1.1 413 Too Big") and out.endswith(b"big"), out


@test("proxy")
def slow_clients_are_dropped():
    start = time.time()
    assert raw(b"") == b""  # Says nothing: closed without a word.
    assert raw(b"GET / HTTP/1.1\r\nHo").startswith(b"HTTP/1.1 408 ")
    with socket.create_connection(("127.0.0.1", lb().http), 10) as s:
        try:
            for _ in range(40):  # A byte now and then does not reset the clock.
                s.sendall(b"G")
                time.sleep(0.1)
            raise AssertionError("a trickle was served for 4 s")
        except OSError:
            pass
    with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
        assert s.recv(100) == b""
    assert time.time() - start < 9


@test("proxy")
def a_flood_of_empty_records_is_dropped():
    # ChangeCipherSpec records are allowed during a handshake, and carry nothing.
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context().wrap_bio(inc, out, server_hostname="localhost").do_handshake()
    except ssl.SSLWantReadError:
        pass
    start = time.time()
    with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
        s.sendall(out.read())
        try:
            while time.time() - start < 6:
                s.sendall(b"\x14\x03\x03\x00\x01\x01" * 50)
            raise AssertionError("still served after 6 s")
        except ConnectionError:
            pass


@test("proxy")
def idle_clients_hold_nobody_up():
    idle = [socket.create_connection(("127.0.0.1", lb().http), 10) for _ in range(400)]
    start = time.time()
    for _ in range(20):
        assert ask("http", "GET", "/")[0].status == 200
    took = time.time() - start
    assert took < 0.5, f"20 requests took {took:.1f} s beside 400 idle connections"
    for s in idle:
        s.close()


@test("proxy")
def a_backend_that_never_accepts_is_given_up():
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        got = list(pool.map(lambda _: ask("http", "GET", "/", host="stalled.test")[0].status, range(20)))
        assert ask("http", "GET", "/")[0].status == 200
    assert set(got) == {502} and time.time() - start < 2, (got, time.time() - start)


def stop(path, sig):
    """Starts a load balancer of its own, leaves a new and a used connection idle on it, asks for path if
    there is one, and sends the signal. Returns the answer, the exit status and the seconds it took."""
    b = Balancer(idle_ms=60000, head_ms=60000, progress_ms=60000)
    try:
        new = socket.create_connection(("127.0.0.1", b.http), 5)
        used = http.client.HTTPSConnection("localhost", b.https, context=context(), timeout=5)
        used.request("GET", "/")
        assert used.getresponse().read() == b"backend-a"
        answer = b""
        with socket.create_connection(("127.0.0.1", b.http), 20) as s:
            if path:
                s.sendall(b"GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n" % path)
            time.sleep(0.5)
            start = time.time()
            b.proc.send_signal(sig)
            time.sleep(0.2)
            try:
                socket.create_connection(("127.0.0.1", b.http), 5).close()
                raise AssertionError("it still accepts connections")
            except ConnectionRefusedError:
                pass
            while path and (got := s.recv(65536)):
                answer += got
        status = b.proc.wait(20)
        took = time.time() - start
        new.close()
        used.close()
        return answer, status, took
    finally:
        b.proc.kill()


@test("proxy")
def stopping_finishes_a_request_in_progress():
    answer, status, took = stop(b"/slow", signal.SIGTERM)
    assert answer.startswith(b"HTTP/1.1 200 OK") and answer.endswith(b"backend-a"), answer
    assert b"Connection: close" in answer and status == 0 and took < 5, (answer, status, took)


@test("proxy")
def stopping_does_not_wait_for_idle_connections():
    for sig in (signal.SIGTERM, signal.SIGINT):
        _, status, took = stop(None, sig)
        assert status == 0 and took < 4, (status, took)


@test("proxy")
def stopping_takes_ten_seconds_at_most():
    answer, status, took = stop(b"/stuck", signal.SIGTERM)
    assert answer == b"" and status == 0 and 8 < took < 10, (answer, status, took)


@test("proxy")
def junk_on_the_https_port():
    # Not a first byte of TLS, after which it would be right to wait for more.
    for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\x80" + os.urandom(299)):
        with socket.create_connection(("127.0.0.1", lb().https), 10) as s:
            s.sendall(junk)
            assert s.recv(100)[:3] == b"\x15\x03\x03"
    assert ask("https", "GET", "/")[0].status == 200


@test("proxy")
def curl_over_https():
    out = subprocess.run(["curl", "-sS", "-m", "10", "--cacert", str(DATA / "ca.pem"), "--resolve",
                          f"a.test:{lb().https}:127.0.0.1", f"https://a.test:{lb().https}/only/this"],
                         capture_output=True, text=True)
    assert out.stdout == "backend-b", out


@test("proxy")
def chromium_over_https():
    # Trusts exactly our leaf's key; every other check stays on. NODE is a node command that finds Playwright.
    node = shlex.split(os.environ.get("NODE", "node"))
    if not shutil.which(node[0]) or subprocess.run([*node, "-e", "require('playwright')"], capture_output=True).returncode:
        raise Skip("no Playwright: set NODE")
    pub = subprocess.run("openssl x509 -in default.pem -pubkey -noout | openssl pkey -pubin -outform der |"
                         " openssl dgst -sha256 -binary | base64", shell=True, cwd=DATA, capture_output=True, text=True)
    js = """
const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch({ args: ['--ignore-certificate-errors-spki-list=' + process.argv[1]] });
  const p = await b.newPage();
  const r = await p.goto(process.argv[2]);
  const d = await r.securityDetails();
  console.log(JSON.stringify([r.status(), await p.innerText('body'), d.protocol]));
  await b.close();
})().catch(e => { console.log(String(e)); process.exit(1); });
"""
    out = subprocess.run([*node, "-e", js, pub.stdout.strip(), f"https://localhost:{lb().https}/"],
                         capture_output=True, text=True, timeout=60)
    assert '[200,"backend-a","TLS 1.3"]' in out.stdout, out


@test("proxy")
def hostile_input_kills_nothing():
    # A slice or index out of range stops a whole Pleb process, so any client could do it.
    rnd = random.Random(7)
    good = [
        "POST /p\u00e4th?q=\U0001f600 HTTP/1.1\r\nHost: \u00fcber.test:80\r\nX-\u00e9: \u20ac\r\nCookie: \u20ac\r\nContent-Length: 3\r\n\r\nabc".encode(),
        "GET http://\u00fc:1/\u00e9 HTTP/1.1\r\nHost: [::1]:80\r\nConnection: \u00e9, ,\r\n\r\n".encode(),
        b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3;x\r\nabc\r\n0\r\nT: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n", b"GET / HTTP/1.1\r\nHost: .\r\n\r\n", b"GET / HTTP/1.1\r\nHost::\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ]:\r\n\r\n", b"\r\n\r\n\r\n", b"GET http:// HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x03abc",
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c, websocket\r\n\r\nPRI * HTTP/2.0\r\n\r\n"]
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context(["http/1.1"]).wrap_bio(inc, out, server_hostname="localhost").do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = out.read()

    def poke(job):
        port, data = job
        try:
            with socket.create_connection(("127.0.0.1", port), 10) as s:
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)
                while s.recv(65536):
                    pass
        except ConnectionError:
            pass

    def damage(data):
        b = bytearray(data)
        for _ in range(rnd.randint(1, 4)):
            at = rnd.randrange(len(b))
            how = rnd.randrange(3)
            if how == 0:
                b[at] = rnd.choice([0, 1, 13, 10, 32, 58, 127, 255, rnd.randrange(256)])
            elif how == 1:
                del b[at:at + rnd.randint(1, 9)]
            else:
                b[at:at] = b[at:at + rnd.randint(1, 9)]
            if not b:
                return b"x"
        return bytes(b)

    jobs = [(lb().http, g) for g in good]
    jobs += [(lb().http, damage(rnd.choice(good))) for _ in range(1500)]
    jobs += [(lb().https, damage(hello)) for _ in range(1500)]
    jobs += [(lb().https, hello[:n]) for n in range(0, len(hello), 3)]
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        list(pool.map(poke, jobs))
    for scheme in ("http", "https"):
        assert ask(scheme, "GET", "/")[0].status == 200


@test("proxy")
def memory_stays_put():
    def rss():
        text = pathlib.Path(f"/proc/{lb().proc.pid}/status").read_text()
        return int(text.split("VmRSS:")[1].split()[0])
    for _ in range(100):
        ask("https", "GET", "/")
    before = rss()
    for _ in range(400):
        ask("https", "GET", "/")
    assert rss() - before < 4000, f"grew from {before} to {rss()} kB over 400 connections"


class Gateway:
    """A gateway with settings of its own. services maps names to backends, and rules is short for one route."""
    running = []

    def __init__(self, services, rules=None, routes=None, start=True, options=(), files=None, env=None, **settings):
        self.http, self.https = free_port(), free_port()
        self.folder = tempfile.mkdtemp(prefix="pleb-gateway-")
        self.path = pathlib.Path(self.folder) / "gateway.json"
        self.conf = {
            "listeners": listeners(self.http, self.https), "certificates": CERTIFICATES,
            "services": {n: s if isinstance(s, dict) else {"endpoints": [endpoint(b.port) for b in s]}
                         for n, s in services.items()},
            "routes": routes or [{"name": "all", "rules": rules}]} | settings
        self.write()
        self.proc = self.stdout = None
        self.options, self.files, self.env = options, files, dict(os.environ, **(env or {}))
        Gateway.running.append(self)
        if start:
            self.start()

    def write(self):
        self.path.write_text(json.dumps(self.conf))

    def start_again(self):
        self.write()
        self.start()

    def start(self):
        self.out = self.stdout or open(pathlib.Path(self.folder) / "out", "wb+")
        self.err = open(pathlib.Path(self.folder) / "err", "wb+")
        self.proc = subprocess.Popen([*(["prlimit", f"--nofile={self.files}:"] if self.files else []), DIR / "bin" / "main", "--config", str(self.path), *self.options], stdout=self.out, stderr=self.err, env=self.env)
        for listener in self.conf["listeners"]:
            wait_for(int(listener["address"].rsplit(":", 1)[1]))

    def check(self):
        return subprocess.run([DIR / "bin" / "main", "check", "--config", str(self.path)], capture_output=True, text=True, timeout=20)

    def said(self, which="err"):
        return (pathlib.Path(self.folder) / which).read_text()

    def reload(self, want="reloaded", **changes):
        """Writes the settings, asks for a reload, and waits for the answer."""
        self.conf |= changes
        self.write()
        return self.reload_as_is(want)

    def reload_as_is(self, want="reloaded"):
        before = len(self.said())
        self.proc.send_signal(signal.SIGHUP)
        for _ in range(500):
            line = next((x for x in self.said()[before:].splitlines(True) if x.startswith("reload") and x.endswith("\n")), "")
            if line:
                break
            time.sleep(0.01)
        assert want in line, (want, line)
        return line

    def client(self, scheme="http", timeout=10):
        if scheme == "http":
            return http.client.HTTPConnection("127.0.0.1", self.http, timeout=timeout)
        return http.client.HTTPSConnection("localhost", self.https, timeout=timeout, context=context())

    def ask(self, method="GET", path="/", scheme="http", host="localhost", body=None, headers=None, c=None):
        """Returns the answer, with its body in .body."""
        c = c or self.client(scheme)
        c.request(method, path, body=body, headers={"Host": host, **(headers or {})})
        r = c.getresponse()
        r.body = r.read()
        return r

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.folder)
        Gateway.running.remove(self)

    def __enter__(self):
        return self

    def __exit__(self, *what):
        if what[0] and self.proc:
            print("the gateway said:", self.said()[-2000:])
        self.stop()

    @classmethod
    def kill_all(cls):
        for g in cls.running[:]:
            g.stop()


def to(*names):
    return [{"service": n} for n in names]


@test("gateway")
def check_command():
    with Gateway({"a": []}, [{"backends": to("a")}], start=False) as g:
        r = g.check()
        assert r.returncode == 0 and r.stdout.strip() == f"{g.path} is good", r
        g.conf["routes"][0]["rules"][0]["bakends"] = []
        g.write()
        r = g.check()
        assert r.returncode == 1 and "routes[0].rules[0].bakends: unknown setting" in r.stdout + r.stderr, r


@test("gateway")
def the_example_is_good():
    r = subprocess.run([DIR / "bin" / "main", "check", "--config", "example.toml"], cwd=DIR, capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r


@test("gateway")
def two_listeners_of_one_kind():
    a, b = Backend("a"), Backend("b")
    ports = free_port(), free_port()
    routes = [{"name": n, "listeners": [n], "rules": [{"backends": to(n)}]} for n in "ab"]
    doors = [{"name": n, "address": f"127.0.0.1:{p}"} for n, p in zip("ab", ports)]
    with Gateway({"a": [a], "b": [b]}, routes=routes, listeners=doors) as g:
        for name, port in zip("ab", ports):
            g.http = port
            assert g.ask().body == name.encode()


@test("gateway")
def rules_by_method_and_header():
    a, b, c = Backend("a"), Backend("b"), Backend("c")
    rules = [{"backends": to("a")}, {"matches": [{"method": "POST"}, {"path_exact": "/b"}], "backends": to("b")},
             {"matches": [{"headers": {"X-Beta": "1"}, "query": {"v": "2"}}], "backends": to("c")}]
    with Gateway({"a": [a], "b": [b], "c": [c]}, rules) as g:
        for scheme in ("http", "https"):
            assert g.ask(scheme=scheme).body == b"a"
            assert g.ask("POST", scheme=scheme, body=b"").body == b"b"
            assert g.ask(path="/b?x=1", scheme=scheme).body == b"b" and g.ask(path="/b/", scheme=scheme).body == b"a"
            assert g.ask(path="/?v=2", headers={"x-beta": "1"}, scheme=scheme).body == b"c"
            assert g.ask(path="/?v=2", scheme=scheme).body == b"a"


@test("gateway")
def rules_share_out_by_weight():
    a, b = Backend("a"), Backend("b")
    rules = [{"backends": [{"service": "a", "weight": 3}, {"service": "b"}]}]
    with Gateway({"a": [a], "b": [b]}, rules) as g:
        c = g.client()
        got = [g.ask(c=c).body for _ in range(400)]
        assert 250 < got.count(b"a") < 350, got.count(b"a")


@test("gateway")
def no_endpoints_is_500_or_503():
    a = Backend("a")
    rules = [{"matches": [{"path": "/none"}]}, {"matches": [{"path": "/empty"}], "backends": to("empty")},
             {"matches": [{"path": "/zero"}], "backends": to("zero")}, {"backends": to("a")}]
    services = {"a": [a], "empty": [], "zero": {"endpoints": [endpoint(a.port, 0)]}}
    with Gateway(services, rules) as g:
        c = g.client()
        for path, want in (("/none", 500), ("/empty", 503), ("/zero", 503), ("/", 200)):
            assert g.ask(path=path, c=c).status == want, path


def on_both(f):
    def run():
        for scheme in ("http", "https"):
            f(scheme)
    run.__name__ = f.__name__
    return run


@test("gateway")
@on_both
def sets_adds_and_removes_headers(scheme):
    a = Backend("a")
    rules = [{"backends": to("a"),
              "request_headers": {"set": {"X-Set": "new"}, "add": {"X-Add": "2"}, "remove": ["X-Gone"]},
              "response_headers": {"set": {"Content-Type": "text/x"}, "add": {"Set-Cookie": "c=3"}, "remove": ["x-none"]}}]
    with Gateway({"a": [a]}, rules) as g:
        sent = {"x-set": "old", "X-ADD": "1", "x-gone": "1", "X-Stays": "1"}
        r = g.ask(scheme=scheme, path="/cookies", headers=sent)
        got = [(k.lower(), v) for k, v in a.seen[-1][2]]
        assert [v for k, v in got if k == "x-set"] == ["new"] and [v for k, v in got if k == "x-add"] == ["1", "2"], got
        assert not [v for k, v in got if k == "x-gone"] and ("x-stays", "1") in got, got
        assert r.headers.get_all("Set-Cookie") == ["a=1", "b=2", "c=3"], r.headers.items()
        r = g.ask(scheme=scheme)
        assert r.headers.get_all("Content-Type") == ["text/x"] and r.body == b"a", r.headers.items()


@test("gateway")
@on_both
def rewrites_the_path_and_host(scheme):
    a = Backend("a")
    rules = [{"matches": [{"path": "/v1"}, {"path": "/old/v1"}], "backends": to("a"), "rewrite": {"prefix": "/", "host": "inner.test"}},
             {"matches": [{"path": "/one"}], "backends": to("a"), "rewrite": {"path": "/other"}}]
    with Gateway({"a": [a]}, rules) as g:
        c = g.client(scheme)
        for path, want in (("/v1/x?q=/v1", "/x?q=/v1"), ("/v1", "/"), ("/old/v1/y", "/y"), ("/one/two?q", "/other?q")):
            assert g.ask("POST", path, body=b"body", c=c).body == b"body"
            _, target, headers, _ = a.seen[-1]
            get = dict(headers)
            assert target == want and get["X-Forwarded-Host"] == "localhost", a.seen[-1]
            assert get["Host"] == ("localhost" if path[1] == "o" and path[2] == "n" else "inner.test"), a.seen[-1]


@test("gateway")
@on_both
def redirects(scheme):
    rules = [{"redirect": {"scheme": "https", "status": 301}},
             {"matches": [{"path": "/docs"}], "redirect": {"host": "docs.test", "prefix": "/d", "status": 308}}]
    with Gateway({}, rules) as g:
        c = g.client(scheme)
        port = g.http if scheme == "http" else g.https
        for method, path, status, want in (
                ("GET", "/a?b=c", 301, "https://localhost/a?b=c"), ("HEAD", "/", 301, "https://localhost/"),
                ("GET", "/docs/x?y", 308, f"{scheme}://docs.test:{port}/d/x?y")):
            r = g.ask(method, path, host=f"localhost:{port}", c=c)
            assert (r.status, r.headers["Location"]) == (status, want), (r.status, r.headers.items())
            assert r.headers["Connection"] == "keep-alive"
        assert g.ask("POST", "/", body=b"x" * 100000, scheme=scheme).status == 301


@test("gateway")
def refused_requests_in_a_row():
    a = Backend("a")
    rules = [{"matches": [{"path": "/a"}], "backends": to("a")}, {"matches": [{"path": "/r"}], "redirect": {"scheme": "https"}}]
    with Gateway({"a": [a]}, rules) as g:
        with socket.create_connection(("127.0.0.1", g.http), 5) as s:
            one = "GET %s HTTP/1.1\r\nHost: h\r\n\r\n"
            s.sendall("".join(one % p for p in ("/none", "/r/1", "/none", "/a")).encode() + b"GET /r HTTP/1.0\r\n\r\n")
            got = b""
            while (more := s.recv(65536)):
                got += more
        assert re.findall(rb"HTTP/1.1 (\d+)", got) == [b"404", b"302", b"404", b"200", b"400"], got


@test("gateway")
@on_both
def reload_changes_routes(scheme):
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}]) as g:
        c = g.client(scheme)
        assert g.ask(c=c).body == b"a"
        g.conf["routes"][0]["rules"][0]["backends"] = to("b")
        g.reload()
        assert g.ask(c=c).body == b"b" and g.ask(scheme=scheme).body == b"b"


@test("gateway")
@on_both
def reload_finishes_what_was_begun(scheme):
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        c = g.client(scheme)
        c.request("GET", "/big", headers={"Host": "localhost"})
        r = c.getresponse()
        got = r.read(1000)
        g.reload(services={"other": {"endpoints": []}}, routes=[{"name": "new", "rules": [{"redirect": {"scheme": "https"}}]}])
        assert g.ask(scheme=scheme).status == 302
        assert got + r.read() == BIG
        assert g.ask(c=c).status == 302


@test("gateway")
def a_broken_file_changes_nothing():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        good = g.path.read_text()
        for text, want in ((good[:len(good) // 2], "not valid JSON"), (good.replace('"rules"', '"rulez"'), "routes[0].rulez: unknown setting"),
                           (good.replace("default.pem", "none.pem"), "cannot read"), ("", "not valid JSON")):
            g.path.write_text(text)
            line = g.reload_as_is("reload refused: ")
            assert want in line and g.ask().body == b"a" and g.ask(scheme="https").body == b"a", line
        g.path.unlink()
        g.reload_as_is("reload refused: config: cannot read")
        assert g.ask().body == b"a"
        g.reload()


@test("gateway")
def reload_reads_certificates_again():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        folder = pathlib.Path(g.folder)
        for kind in ("pem", "key.pem"):
            shutil.copy(DATA / f"default.{kind}", folder / f"cert.{kind}")
        g.reload(certificates=[{"cert": str(folder / "cert.pem"), "key": str(folder / "cert.key.pem")}])
        c = g.client("https")
        assert g.ask(c=c).body == b"a"
        for kind in ("pem", "key.pem"):
            shutil.copy(DATA / f"a.{kind}", folder / f"cert.{kind}")

        def names():
            unchecked = ssl.create_default_context()
            unchecked.check_hostname, unchecked.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection(("127.0.0.1", g.https), 5) as raw, unchecked.wrap_socket(raw) as s:
                return s.getpeercert(True)
        before = names()
        g.reload_as_is()
        assert names() != before and g.ask(c=c).body == b"a"


@test("gateway")
def reload_opens_and_closes_listeners():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        old, new = g.conf["listeners"], free_port()
        c = g.client()
        assert g.ask(c=c).headers["Connection"] == "keep-alive"
        with socket.create_server(("127.0.0.1", 0)) as taken:
            other = free_port()
            g.reload("reload refused: cannot listen on", listeners=old + [
                {"name": "x", "address": f"127.0.0.1:{other}"}, {"name": "y", "address": "127.0.0.1:%d" % taken.getsockname()[1]}])
            try:
                socket.create_connection(("127.0.0.1", other), 2).close()
                raise AssertionError("half of a refused reload is in use")
            except ConnectionRefusedError:
                pass
        assert g.ask(c=c).body == b"a"
        g.reload(listeners=[{"name": "new", "address": f"127.0.0.1:{new}"}, old[1]])
        assert g.ask(c=c).headers["Connection"] == "close"
        try:
            socket.create_connection(("127.0.0.1", g.http), 2).close()
            raise AssertionError("the old listener is still open")
        except ConnectionRefusedError:
            pass
        assert g.ask(scheme="https").body == b"a"
        first, g.http = g.http, new
        assert g.ask().body == b"a"
        # The same address again, and with the other protocol.
        g.reload(listeners=[{"name": "new", "address": f"127.0.0.1:{new}", "protocol": "https"}, {"name": "old", "address": f"127.0.0.1:{first}"}])
        g.http, g.https = first, new
        assert g.ask().body == b"a" and g.ask(scheme="https").body == b"a"


@test("gateway")
def reload_keeps_backend_connections():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"a": [a], "b": [b]}, [{"matches": [{"path": "/b"}], "backends": to("b")}, {"backends": to("a")}]) as g:
        c = g.client()
        for _ in range(3):
            assert g.ask(c=c).body == b"a" and g.ask(path="/b", c=c).body == b"b"
        assert (a.connections, b.connections) == (1, 1)
        del g.conf["services"]["b"]
        g.reload(routes=[{"name": "all", "rules": [{"backends": to("a")}]}])
        assert g.ask(c=c).body == b"a" and a.connections == 1
        time.sleep(0.2)
        assert b.closed == 1, "the connection to a backend that is gone stays open"


@test("gateway")
def files_are_not_watched():
    a, b = Backend("a"), Backend("b")
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}]) as g:
        g.conf["routes"][0]["rules"][0]["backends"] = to("b")
        g.write()
        end = time.time() + 3
        while time.time() < end:
            assert g.ask().body == b"a"
            time.sleep(0.05)
        g.reload_as_is()
        assert g.ask().body == b"b"


@test("gateway")
def a_hundred_reloads_under_load():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"x": [a]}, [{"backends": to("x")}]) as g:
        done, bad, count = threading.Event(), [], [0]

        def load(scheme, kept):
            c = g.client(scheme)
            while not done.is_set():
                try:
                    r = g.ask("GET" if kept else "POST", scheme=scheme, body=None if kept else b"x", c=c if kept else None)
                    if r.status != 200 or r.body not in (b"a", b"b", b"x"):
                        bad.append((r.status, r.body))
                    count[0] += 1
                except Exception as e:
                    bad.append(repr(e))
                    c = g.client(scheme)
        threads = [threading.Thread(target=load, args=(s, k)) for s in ("http", "https") for k in (True, False) for _ in range(3)]
        for t in threads:
            t.start()
        for i in range(100):
            ends = [[a], [b], [a, b]][i % 3]
            g.reload(services={"x": {"endpoints": [endpoint(e.port) for e in ends]}})
        done.set()
        for t in threads:
            t.join()
        assert not bad and count[0] > 500, (count[0], len(bad), bad[:5])


HEALTH = {"path": "/health", "interval_ms": 100, "timeout_ms": 300}


def bodies(g, n=20):
    c = g.client()
    return {g.ask(c=c).body for _ in range(n)}


def soon(what, seconds=5):
    end = time.time() + seconds
    while not what():
        assert time.time() < end, "it never happened"
        time.sleep(0.02)


@test("gateway")
def a_sick_endpoint_gets_no_traffic_and_comes_back():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    ends = [endpoint(a.port), endpoint(b.port)]
    with Gateway({"x": {"endpoints": ends, "health": HEALTH}}, [{"backends": to("x")}]) as g:
        assert bodies(g) == {b"a", b"b"}
        a.sick = "yes"
        soon(lambda: bodies(g) == {b"b"})
        assert bodies(g, 100) == {b"b"}
        # A reload does not forget it.
        g.reload()
        assert bodies(g, 100) == {b"b"}
        a.sick = None
        soon(lambda: bodies(g) == {b"a", b"b"})


@test("gateway")
def all_sick_is_503():
    a = Backend("a")
    a.sick = "yes"
    with Gateway({"x": {"endpoints": [endpoint(a.port)], "health": HEALTH}}, [{"backends": to("x")}]) as g:
        assert g.ask().status == 200
        soon(lambda: g.ask().status == 503)
        g.reload(services={"x": {"endpoints": [endpoint(a.port)]}})
        assert g.ask().status == 200


@test("gateway")
def a_check_that_hangs_holds_up_no_other():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    a.sick, b.sick = "hang", "yes"
    services = {n: {"endpoints": [endpoint(s.port)], "health": HEALTH} for n, s in (("a", a), ("b", b))}
    with Gateway(services, [{"matches": [{"path": "/a"}], "backends": to("a")}, {"backends": to("b")}]) as g:
        soon(lambda: g.ask().status == 503, 1)
        soon(lambda: g.ask(path="/a").status == 503, 3)


@test("gateway")
def checks_without_a_path_only_connect():
    dead, a = free_port(), Backend("a", keep=True)
    health = {"interval_ms": 100}
    services = {"x": {"endpoints": [endpoint(dead), endpoint(a.port)], "health": health}, "y": {"endpoints": [endpoint(dead)], "health": health}}
    with Gateway(services, [{"matches": [{"path": "/y"}], "backends": to("y")}, {"backends": to("x")}]) as g:
        soon(lambda: g.ask(path="/y").status == 503)
        Backend("back", port=dead)
        soon(lambda: g.ask(path="/y").body == b"back")


@test("gateway")
def refusing_endpoints_are_left_alone():
    # Connecting to a listener with a full queue takes until the time limit, which tells the two cases apart.
    full, a = socket.create_server(("127.0.0.1", 0), backlog=0), Backend("a", keep=True)
    fill = [socket.socket() for _ in range(4)]
    for s in fill:
        s.setblocking(False)
        s.connect_ex(full.getsockname())
    time.sleep(0.2)
    port = full.getsockname()[1]
    services = {"x": {"endpoints": [endpoint(port, 1000), endpoint(a.port)]}, "alone": {"endpoints": [endpoint(port)]}}
    with Gateway(services, [{"matches": [{"path": "/alone"}], "backends": to("alone")}, {"backends": to("x")}], timeouts={"connect_ms": 200}) as g:
        c = g.client()
        times = []
        for _ in range(8):
            start = time.time()
            assert g.ask(c=c).body == b"a"
            times.append(time.time() - start)
        assert min(times[:3]) > 0.19 and max(times[3:]) < 0.1, times
        # With nobody else there it is tried anyway.
        start = time.time()
        assert [g.ask(path="/alone", c=c).status for _ in range(5)] == [502] * 5
        assert time.time() - start > 0.9


def pair(retry=None, **limits):
    """A gateway in front of a and b."""
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    rule = {"backends": to("x")} | ({"retry": retry} if retry else {}) | ({"timeouts": limits} if limits else {})
    return a, b, Gateway({"x": [a, b]}, [rule])


@test("gateway")
@on_both
def retries_a_503_on_the_other_endpoint(scheme):
    a, b, g = pair({"attempts": 1})
    with g:
        c = g.client(scheme)
        assert {g.ask(path="/fails-on-a", c=c).status for _ in range(30)} == {200}
        assert len(a.seen) > 3 and len(b.seen) == 30


@test("gateway")
def without_retries_a_503_is_passed_on():
    a, b, g = pair()
    with g:
        assert {g.ask(path="/fails-on-a").status for _ in range(30)} == {200, 503} and len(a.seen) + len(b.seen) == 30


@test("gateway")
def posts_are_not_retried():
    a, b, g = pair({"attempts": 3})
    with g:
        got = [g.ask(m, "/fails-on-a", body=body).status for m, body in (("POST", b"x"), ("POST", b""), ("GET", b"x")) for _ in range(20)]
        assert set(got) == {200, 503} and len(a.seen) + len(b.seen) == 60


@test("gateway")
def the_last_answer_is_passed_on():
    a, b, g = pair({"attempts": 2, "on": [503]})
    with g:
        r = g.ask(path="/fails")
        assert r.status == 503 and r.body in (b"a", b"b") and len(a.seen) + len(b.seen) == 3 and a.seen and b.seen
        # 502 is not on the list.
        assert g.ask(path="/nonsense").status == 502 and len(a.seen) + len(b.seen) == 4


@test("gateway")
def broken_answers_are_retried():
    a, b, g = pair({"attempts": 1})
    with g:
        assert g.ask(path="/nonsense").status == 502 and len(a.seen) == len(b.seen) == 1


@test("gateway")
def no_retry_after_the_answer_began():
    a, b, g = pair({"attempts": 3})
    with g:
        try:
            g.ask(path="/dies")
            raise AssertionError("a short answer looks whole")
        except http.client.IncompleteRead as e:
            assert e.partial == b"only this"
        assert len(a.seen) + len(b.seen) == 1


@test("gateway")
@on_both
def the_request_limit_is_504(scheme):
    a, b, g = pair({"attempts": 5}, request_ms=300)
    with g:
        c = g.client(scheme)
        start = time.time()
        assert g.ask(path="/slow", c=c).status == 504
        assert 0.25 < time.time() - start < 0.6
        assert g.ask(c=c).status == 200


@test("gateway")
@on_both
def the_limit_cuts_an_answer_that_has_begun(scheme):
    a, b, g = pair(request_ms=500)
    with g:
        start = time.time()
        try:
            g.ask(path="/dribble", scheme=scheme)
            raise AssertionError("it came whole")
        except (http.client.IncompleteRead, ssl.SSLError):
            pass
        assert 0.4 < time.time() - start < 0.9


@test("gateway")
def the_limit_covers_a_slow_upload():
    a, b, g = pair(request_ms=400)
    with g, socket.create_connection(("127.0.0.1", g.http), 5) as s:
        s.sendall(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n1")
        start = time.time()
        assert s.recv(100).startswith(b"HTTP/1.1 504") and 0.3 < time.time() - start < 0.8


@test("gateway")
def the_backend_limit_allows_a_retry():
    a, b, g = pair({"attempts": 1}, backend_ms=300, request_ms=3000)
    with g:
        for _ in range(8):
            assert g.ask(path="/slow-on-a").body == b"b"
        assert len(a.seen) > 0


def admin(g):
    """Adds an admin address to the settings. Returns a function that asks there."""
    port = free_port()
    g.conf["admin"] = {"address": f"127.0.0.1:{port}"}
    g.write()
    g.start()

    def get(path="/metrics"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read().decode()
    return get


def numbers(text):
    return {line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1]) for line in text.splitlines() if line and line[0] != "#"}


@test("gateway")
def metrics_count_what_happened():
    a, dead = Backend("a", keep=True), free_port()
    services = {"a": [a], "x": {"endpoints": [endpoint(a.port), endpoint(dead, 1000)]}, "sick": {"endpoints": [endpoint(dead)], "health": HEALTH}}
    routes = [{"name": "main", "hosts": ["localhost"], "rules": [{"matches": [{"path": "/x"}], "backends": to("x")},
                                                               {"backends": to("a"), "retry": {"attempts": 2, "on": [503]}}]},
              {"name": "to", "hosts": ["r.test"], "rules": [{"redirect": {"scheme": "https"}}]}]
    with Gateway(services, routes=routes, start=False) as g:
        get = admin(g)
        c, s = g.client(), g.client("https")
        for _ in range(7):
            assert g.ask(c=c).status == 200
        for _ in range(3):
            assert g.ask(c=s).status == 200
        assert g.ask(path="/fails", c=c).status == 503 and g.ask(host="r.test", c=c).status == 302
        assert g.ask(host="none.test", c=c).status == 404 and g.ask(path="/x", c=c).status == 200
        assert raw_to(g.http, b"nonsense\r\n\r\n").startswith(b"HTTP/1.1 400")
        assert raw_to(g.https, b"GET / HTTP/1.1\r\n\r\n")[:1] == b"\x15"
        soon(lambda: numbers(get()[1])[f'pleb_gateway_endpoint_up{{service="sick",endpoint="127.0.0.1:{dead}"}}'] == 0)
        # Counts may take a fifth of a second to show up.
        soon(lambda: numbers(get()[1])['pleb_gateway_request_duration_seconds_count{route="main"}'] == 12)
        n = numbers(get()[1])

        def requests(listener, route, status):
            return n.get(f'pleb_gateway_requests_total{{listener="{listener}",route="{route}",status="{status}"}}', 0)
        assert (requests("web", "main", 200), requests("secure", "main", 200), requests("web", "main", 503)) == (8, 3, 1), n
        assert (requests("web", "to", 302), requests("web", "", 404), requests("web", "", 400)) == (1, 1, 1), n
        assert n['pleb_gateway_request_duration_seconds_count{route="main"}'] == 12
        assert 0 < n['pleb_gateway_request_duration_seconds_sum{route="main"}'] < 5

        def end(what, service, port):
            return n[f'pleb_gateway_{what}{{service="{service}",endpoint="127.0.0.1:{port}"}}']
        assert (end("attempts_total", "a", a.port), end("retries_total", "a", a.port), end("attempt_failures_total", "a", a.port)) == (13, 2, 0)
        assert end("attempts_total", "x", a.port) == 1 and end("attempts_total", "x", dead) == end("attempt_failures_total", "x", dead)
        assert end("endpoint_up", "a", a.port) == 1
        assert n["pleb_gateway_connections"] == 2 and n["pleb_gateway_reload_success"] == 1 and time.time() - n["pleb_gateway_reload_timestamp_seconds"] < 60
        assert n['pleb_gateway_tls_handshakes_total{result="ok"}'] == 1 and n['pleb_gateway_tls_handshakes_total{result="failed"}'] == 1
        c.close()
        s.close()
        soon(lambda: numbers(get()[1])["pleb_gateway_connections"] == 0)


def raw_to(port, data):
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(data)
        out = b""
        while (got := s.recv(65536)):
            out += got
        return out


@test("gateway")
def metrics_never_go_down_on_reload():
    a, b = Backend("a"), Backend("b")
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}], start=False) as g:
        get = admin(g)
        for _ in range(5):
            g.ask()
        time.sleep(0.3)
        before = numbers(get()[1])
        g.conf["services"] = {"b": g.conf["services"]["b"]}
        g.conf["listeners"].reverse()
        g.reload(routes=[{"name": "first", "hosts": ["new.test"], "rules": [{"backends": to("b")}]}, {"name": "all", "rules": [{"backends": to("b")}]}])
        g.ask()
        time.sleep(0.3)
        after = numbers(get()[1])
        for k, v in before.items():
            if "_up" not in k:
                assert after[k] >= v, (k, v, after[k])
        assert after['pleb_gateway_requests_total{listener="web",route="all",status="200"}'] == 6
        assert f'pleb_gateway_endpoint_up{{service="a",endpoint="127.0.0.1:{a.port}"}}' not in after
        g.path.write_text("{")
        g.reload_as_is("reload refused")
        assert numbers(get()[1])["pleb_gateway_reload_success"] == 0


@test("gateway")
def labels_ignore_clients():
    a = Backend("a")
    with Gateway({"a": [a]}, routes=[{"name": "a", "hosts": ["a.test"], "rules": [{"backends": to("a")}]}], start=False) as g:
        get = admin(g)
        c = g.client()
        assert g.ask(host="x", c=c).status == 404
        soon(lambda: 'status="404"} 1' in get()[1])
        lines = len(get()[1].splitlines())
        for i in range(1000):
            assert g.ask("M%d" % i, f"/{i}", host=f"h{i}.test", c=c).status == 404
        soon(lambda: 'status="404"} 1001' in get()[1])
        assert len(get()[1].splitlines()) == lines


@test("gateway")
def ready_until_stopping():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"backends": to("a")}], start=False) as g:
        get = admin(g)
        assert [get(p)[0] for p in ("/readyz", "/healthz", "/", "/metrics?x")] == [200, 200, 404, 404]
        c = g.client()
        c.request("GET", "/slow", headers={"Host": "h"})
        time.sleep(0.2)
        g.proc.send_signal(signal.SIGTERM)
        time.sleep(0.2)
        assert [get(p)[0] for p in ("/readyz", "/healthz")] == [503, 200]
        assert c.getresponse().read() == b"a" and g.proc.wait(5) == 0


def log_lines(g):
    return [json.loads(line) for line in g.said("out").splitlines()]


@test("gateway")
def logs_each_request():
    a = Backend("a")
    with Gateway({"a": [a]}, [{"matches": [{"path": "/a"}], "backends": to("a")}], start=False) as g:
        g.conf["routes"][0]["name"] = 'say "all"'
        g.start_again()
        c = g.client()
        assert g.ask("POST", "/a/b?secret=1", host="H:80", body=b"12345", c=c).status == 200
        assert g.ask(path="/caf%C3%A9", c=c).status == 404
        raw_to(g.http, b"what\r\n\r\n")
        try:
            g.ask(path="/a/dies", scheme="https")
        except (http.client.IncompleteRead, ssl.SSLError):
            pass
        soon(lambda: len(log_lines(g)) == 4)
        # Each thread hands over its own lines, so they are not in order.
        one, two, three, four = (next(e for e in log_lines(g) if e["path"] == p) for p in ("/a/b", "/caf%C3%A9", "", "/a/dies"))
        assert "secret" not in g.said("out")
        assert (one["client"], one["listener"], one["route"], one["method"], one["host"], one["path"], one["status"]) == (
            "127.0.0.1", "web", 'say "all"', "POST", "H:80", "/a/b", 200), one
        assert one["received"] > 5 and one["sent"] > 5 and 0 < one["duration_ms"] < 5000 and one["attempts"] == 1 and one["problem"] == ""
        assert one["endpoint"] == f"127.0.0.1:{a.port}"
        when = datetime.datetime.fromisoformat(one["time"].replace("Z", "+00:00")).timestamp()
        assert abs(time.time() - when) < 10, one["time"]
        assert (two["status"], two["path"], two["route"], two["endpoint"], two["problem"]) == (404, "/caf%C3%A9", "", "", "no rule is for this")
        assert three["status"] == 400 and three["problem"] == "the request is malformed"
        assert four["listener"] == "secure" and four["status"] == 200
        g.reload(log={"access": "off"})
        assert g.ask(path="/a").status == 200
        time.sleep(0.3)
        assert len(log_lines(g)) == 4


@test("gateway")
def problems_are_logged():
    a, dead = Backend("a"), free_port()
    services = {"a": [a], "dead": {"endpoints": [endpoint(dead)]}, "none": []}
    rules = [{"matches": [{"path": f"/{n}"}], "backends": to(n)} for n in ("dead", "none")] + [{"backends": to("a"), "timeouts": {"request_ms": 300}}]
    with Gateway(services, rules) as g:
        for path in ("/dead", "/none", "/slow", "/nonsense", "/dies"):
            try:
                g.ask(path=path)
            except http.client.IncompleteRead:
                pass
        c = g.client()
        c.request("POST", "/", headers={"Host": "h", "Content-Length": "10"})
        c.sock.sendall(b"12")
        time.sleep(0.1)
        c.close()
        soon(lambda: len(log_lines(g)) == 6)
        assert sorted((e["status"], e["problem"]) for e in log_lines(g)) == sorted([
            (502, "no endpoint takes connections"), (503, "no endpoint is up"), (504, "the backend did not answer in time"),
            (502, "the backend sent no proper answer"), (200, "the answer was cut off"), (499, "the client went away")]), log_lines(g)


@test("gateway")
def the_log_is_complete_after_stopping():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}]) as g:
        def many(n):
            c = g.client()
            for _ in range(n):
                g.ask(c=c)
        threads = [threading.Thread(target=many, args=(500,)) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        g.proc.send_signal(signal.SIGTERM)
        assert g.proc.wait(12) == 0 and len(log_lines(g)) == 4000


@test("gateway")
def a_blocked_log_does_not_hold_up_traffic():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], start=False) as g:
        reader, g.stdout = os.pipe()
        get = admin(g)
        os.close(g.stdout)
        path = "/" + "x" * 30000

        def many():
            c = g.client()
            for _ in range(150):
                assert g.ask(path=path, c=c).status == 200
        threads = [threading.Thread(target=many) for _ in range(8)]
        start = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert time.time() - start < 20
        lost = numbers(get()[1])["pleb_gateway_log_lines_lost_total"]
        assert lost > 0, lost
        # And when nobody is there at all any more.
        os.close(reader)
        assert g.ask().status == 200
        time.sleep(0.3)
        assert g.ask().status == 200
        g.proc.send_signal(signal.SIGTERM)
        assert g.proc.wait(5) == 0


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
def damaged_settings_stop_nothing():
    rnd = random.Random(11)
    a = Backend("a", keep=True)
    example = (DIR / "example.toml").read_text().replace("testdata/", str(DATA) + "/")
    full = json.dumps({"listeners": listeners(1, 2), "certificates": CERTIFICATES, "admin": {"address": "[::1]:9"}, "log": {"access": "off"},
                       "services": {"a": {"endpoints": [endpoint(a.port)], "health": HEALTH}},
                       "routes": [{"name": "r", "hosts": ["*.x.test"], "rules": [
                           {"matches": [{"path": "/a", "method": "GET", "headers": {"a": "b"}, "query": {"c": "d"}}], "backends": to("a"), "retry": {"on": [503]},
                            "request_headers": {"set": {"x": "\u00e9"}, "remove": ["y"]}, "rewrite": {"prefix": "/b"}, "timeouts": {"request_ms": 5}},
                           {"redirect": {"port": 81, "path": "/"}}]}]})
    with tempfile.TemporaryDirectory() as folder:
        def one(job):
            i, text = job
            path = pathlib.Path(folder) / f"{i}{'.toml' if i % 2 else '.json'}"
            path.write_bytes(text)
            r = subprocess.run([DIR / "bin" / "main", "check", "--config", str(path)], capture_output=True, timeout=20)
            return r.returncode, r.stdout + r.stderr, text
        jobs = []
        for i in range(1500):
            b = bytearray((example if i % 2 else full).encode())
            for _ in range(rnd.randint(1, 4)):
                at = rnd.randrange(len(b))
                b[at:at + rnd.choice([0, 1, 1, 5])] = rnd.choice([b"", b"\xff", b"\x00", b"{", b"}", b"[", b"]", b'"', b"=", b"\n", b"-", b"9999999999999999", b"null", b"\xc3\xa9"])
            jobs.append((i, bytes(b)))
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for status, said, text in pool.map(one, jobs):
                assert status in (0, 1) and (b" is good" in said or b"config: " in said), (status, said, text)


def need_ipv6():
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError:
        raise Skip("no IPv6 here") from None


@test("gateway")
@on_both
def ipv6_from_end_to_end(scheme):
    need_ipv6()
    a = Backend("a", keep=True, host="::1")
    http_port, https_port = free_port(), free_port()
    doors = [{"name": "web", "address": f"[::]:{http_port}"}, {"name": "secure", "address": f"[::]:{https_port}", "protocol": "https"}]
    services = {"a": {"endpoints": [{"address": f"[::1]:{a.port}"}], "health": HEALTH}}
    with Gateway(services, [{"matches": [{"path": "/to"}], "redirect": {"path": "/x"}}, {"backends": to("a")}], listeners=doors) as g:
        port = http_port if scheme == "http" else https_port
        g.http, g.https = http_port, https_port
        for host in ("::1", "127.0.0.1"):
            c = http.client.HTTPConnection("localhost", port)
            c.sock = socket.create_connection((host, port), 5)
            if scheme == "https":
                c.sock = context().wrap_socket(c.sock, server_hostname="localhost")
            for _ in range(3):
                r = g.ask(host=f"[::1]:{port}", c=c)
                headers = dict(a.seen[-1][2])
                assert r.body == b"a" and headers["X-Forwarded-For"] == host and headers["Host"] == f"[::1]:{port}", headers
            assert g.ask(path="/to", host=f"[::1]:{port}", c=c).headers["Location"] == f"{scheme}://[::1]:{port}/x"
        soon(lambda: len(log_lines(g)) == 8)
        assert {e["client"] for e in log_lines(g)} == {"::1", "127.0.0.1"} and {e["endpoint"] for e in log_lines(g)} == {f"[::1]:{a.port}", ""}
        a.sick = "yes"
        soon(lambda: g.ask().status == 503)


@test("gateway")
def watches_its_file():
    a, b = Backend("a"), Backend("b")
    g = Gateway({"a": [a], "b": [b]}, [{"backends": [{"service": "a"}]}], options=["--watch"])
    assert g.ask().body == b"a"

    def change(service):
        g.conf["routes"][0]["rules"][0]["backends"][0]["service"] = service
        part = g.path.with_suffix(".part")
        part.write_text(json.dumps(g.conf))
        part.rename(g.path)
    change("b")
    soon(lambda: g.ask().body == b"b")
    change("nowhere")
    soon(lambda: "reload refused" in g.said())
    assert g.ask().body == b"b"
    change("a")
    soon(lambda: g.ask().body == b"a")
    said = g.said()
    time.sleep(0.6)
    assert g.said() == said, "reloads without a change"


@test("gateway")
def drains_when_told_to_stop():
    a = Backend("a")
    g = Gateway({"a": [a]}, [{"backends": [{"service": "a"}]}], timeouts={"drain_ms": 1500})
    for scheme in ("http", "https"):
        c = g.client(scheme)
        assert "Connection" not in g.ask(c=c).headers or g.ask(c=c).headers["Connection"] != "close"
        g.kept = getattr(g, "kept", []) + [c]
    start = time.time()
    # A broken file is no reason to forget about the clients.
    g.path.write_text("{")
    g.proc.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    for c in g.kept:
        r = g.ask(c=c)
        assert r.status == 200 and r.headers["Connection"] == "close", r.headers
    while time.time() - start < 1.2:
        r = g.ask()
        assert r.status == 200 and r.headers["Connection"] == "close", r.headers
    assert g.proc.wait(5) == 0 and 1.4 < time.time() - start < 3.5, time.time() - start


@test("gateway")
def takes_more_connections_than_files_at_first():
    a = Backend("a")
    g = Gateway({"a": [a]}, [{"backends": [{"service": "a"}]}], files=64)
    kept = [g.client() for _ in range(300)]
    for c in kept:
        assert g.ask(c=c).status == 200
    for c in kept:
        assert g.ask(c=c).status == 200
        c.close()


@test("gateway")
def wildcards_for_one_label():
    a, b = Backend("a"), Backend("b")
    g = Gateway({"a": [a], "b": [b]}, routes=[
        {"name": "one", "hosts": ["*.x.test"], "one_label": True, "rules": [{"backends": [{"service": "a"}]}]},
        {"name": "all", "hosts": ["*.y.test"], "rules": [{"backends": [{"service": "b"}]}]}])
    for host, want in (("a.x.test", b"a"), ("b.a.x.test", 404), ("x.test", 404), ("a.y.test", b"b"), ("b.a.y.test", b"b"), ("y.test", 404)):
        r = g.ask(host=host)
        assert (r.body if r.status == 200 else r.status) == want, (host, r.status, r.body)


class Secure(http.server.ThreadingHTTPServer):
    """An HTTPS backend that says who it is, how many connections it has had, and what it was sent."""
    daemon_threads = True

    def __init__(self, chain="ec", said="a", port=0, address="127.0.0.1"):
        self.said, self.taken, self.names = said, 0, []
        me = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                size = int(self.path[2:].strip("/")) if self.path[1:2] == "n" else 0
                if self.headers.get("Upgrade"):
                    self.send_response(101)
                    self.send_header("Upgrade", "websocket")
                    self.send_header("Connection", "Upgrade")
                    self.end_headers()
                    while data := self.connection.recv(65536):
                        self.connection.sendall(data.upper())
                    self.close_connection = True
                    return
                self.say(b"x" * size or me.said.encode())

            def do_POST(self):
                # Reads slowly at first, so that the gateway has to wait.
                time.sleep(0.05)
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.say(hashlib.sha256(body).hexdigest().encode())

            def say(self, body):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        super().__init__((address, port), Handler)
        self.port = self.server_address[1]
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(DATA / f"chain-{chain}.pem", DATA / f"chain-{chain}.key.pem")
        c.sni_callback = lambda s, name, _: self.names.append(name)
        self.context = c
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def finish_request(self, request, address):
        self.taken += 1
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as s:
                super().finish_request(s, address)
        except OSError:
            pass

    def shutdown_request(self, request):
        try:
            request.close()
        except OSError:
            pass


def over_tls(*backends, **tls):
    return {"endpoints": [endpoint(b.port) for b in backends], "tls": {"ca": str(DATA / "roots.pem"), "name": "api.test"} | tls}


@test("gateway")
def backends_over_tls():
    for chain in ("ec", "rsa-middle", "p384", "small"):
        b = Secure(chain)
        with Gateway({"x": over_tls(b)}, [{"backends": to("x")}]) as g:
            for scheme in ("http", "https"):
                c = g.client(scheme)
                for size in (1, 100, 16384, 16385, 3000000):
                    assert g.ask(path=f"/n{size}", c=c).body == b"x" * size
                for size in (1, 5000, 3000000):
                    body = os.urandom(size)
                    assert g.ask("POST", "/", body=body, c=c).body.decode() == hashlib.sha256(body).hexdigest()
            # Connections are kept, also by a backend that sends session tickets when it likes.
            before = b.taken
            for _ in range(50):
                assert g.ask(c=c).body == b"a"
            assert b.taken == before, (chain, before, b.taken)
        assert set(b.names) == {"api.test"}, b.names
        b.shutdown()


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


@test("gateway")
def backends_that_are_not_who_they_should_be():
    good = Secure()
    for chain, why in (("ec-expired", "expired"), ("ec-false", "no trusted"), ("ec-gap", "no trusted")):
        b = Secure(chain)
        with Gateway({"x": over_tls(b)}, [{"backends": to("x")}]) as g:
            assert g.ask().status == 502 and why in g.said(), g.said()
    with Gateway({"x": over_tls(good, name="other.test")}, [{"backends": to("x")}]) as g:
        assert g.ask().status == 502 and "not for other.test" in g.said()
    # A backend without TLS, and by default the system's authorities, who don't know this one.
    plain = Backend("a")
    with Gateway({"x": over_tls(plain)}, [{"backends": to("x")}], timeouts={"connect_ms": 500}) as g:
        assert g.ask().status == 502
    # The good one of two takes over, and checks take the bad one out.
    bad = Secure("ec-expired")
    with Gateway({"x": over_tls(good, bad) | {"health": {"path": "/", "interval_ms": 100}}}, [{"backends": to("x")}]) as g:
        for _ in range(30):
            assert g.ask().body == b"a"
        time.sleep(0.8)
        for _ in range(30):
            assert g.ask().body == b"a"
    g = Gateway({"x": over_tls(good, ca="/nowhere")}, [{"backends": to("x")}], start=False)
    r = g.check()
    assert r.returncode and "services.x.tls.ca: cannot read /nowhere" in r.stderr, r.stderr


class Names(threading.Thread):
    """A DNS server. zone maps names to addresses; big ones only fit over TCP."""

    def __init__(self, zone, ttl=1):
        super().__init__(daemon=True)
        self.zone, self.ttl, self.asked, self.silent = zone, ttl, collections.Counter(), False
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port))
                break
            except OSError:  # Something else has that port for TCP.
                self.udp.close()
        self.start()

    def run(self):
        while True:
            s = select.select([self.udp, self.tcp], [], [])[0][0]
            if s is self.udp:
                data, who = s.recvfrom(4096)
                out = self.answer(data)
                if not self.silent:
                    # Somebody else's answer comes first.
                    s.sendto(b"\0\0" + out[2:], who)
                    s.sendto(out if len(out) <= 512 else out[:2] + b"\x83\x80" + out[4:6] + b"\0" * 6 + data[12:], who)
            else:
                c, _ = s.accept()
                with c:
                    size = struct.unpack(">H", read_exactly(c, 2))[0]
                    out = self.answer(read_exactly(c, size))
                    c.sendall(struct.pack(">H", len(out)) + out)

    def answer(self, q):
        labels, at = [], 12
        while q[at]:
            labels.append(q[at + 1:at + 1 + q[at]].decode())
            at += 1 + q[at]
        name, kind = ".".join(labels), struct.unpack(">H", q[at + 1:at + 3])[0]
        self.asked[name] += 1
        body, n = b"", 0
        known = name in self.zone
        for a in self.zone.get(name, []):
            if a.startswith("="):
                alias = b"".join(bytes([len(x)]) + x.encode() for x in a[1:].split(".")) + b"\0"
                body += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, self.ttl, len(alias)) + alias
                n += 1
                for t in self.zone[a[1:]]:
                    if (":" in t) == (kind == 28):
                        raw = socket.inet_pton(socket.AF_INET6 if ":" in t else socket.AF_INET, t)
                        body += alias + struct.pack(">HHIH", kind, 1, self.ttl, len(raw)) + raw
                        n += 1
            elif (":" in a) == (kind == 28):
                raw = socket.inet_pton(socket.AF_INET6 if ":" in a else socket.AF_INET, a)
                body += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, self.ttl, len(raw)) + raw
                n += 1
        return q[:2] + struct.pack(">HHHHH", 0x8180 if known else 0x8183, 1, n, 0, 0) + q[12:at + 5] + body


@test("gateway")
def backends_by_name():
    # The same port at different addresses of the loopback network.
    a = Secure(said="a", address="127.0.0.2")
    b = Secure(said="b", address="127.0.0.3", port=a.port)
    zone = {"one.test": ["127.0.0.2"], "alias.test": ["=one.test"], "both.test": ["127.0.0.2", "127.0.0.3"], "short.corp.test": ["127.0.0.3"],
            "many.test": [f"127.0.1.{n}" for n in range(1, 60)] + ["127.0.0.2"]}
    dns = Names(zone)
    (DATA / "resolv.conf").write_text("# a comment\nsearch corp.test\noptions ndots:2\nnameserver 127.0.0.1\n")
    env = {"PLEB_GATEWAY_RESOLV": str(DATA / "resolv.conf"), "PLEB_GATEWAY_DNS_PORT": str(dns.port)}

    def service(name, **tls):
        return {"endpoints": [{"address": f"{name}:{a.port}"}], "tls": {"ca": str(DATA / "roots.pem"), "name": "api.test"} | tls}
    names = ("one.test", "alias.test", "both.test", "short", "many.test", "gone.test")
    rules = [{"matches": [{"path": f"/{n}"}], "backends": to(n)} for n in names]
    with Gateway({n: service(n) for n in names}, rules, env=env) as g:
        get = lambda n: (lambda r: r.body.decode() if r.status == 200 else r.status)(g.ask(path=f"/{n}"))
        assert (get("one.test"), get("alias.test"), get("short"), get("gone.test")) == ("a", "a", "b", 503)
        assert {get("both.test") for _ in range(40)} == {"a", "b"}
        # Only one of these 60 answers, and it is found.
        assert get("many.test") == "a"
        # A new address takes over, without a failed request, and the old one goes on being used until then.
        zone["one.test"] = ["127.0.0.3"]
        start = time.time()
        while get("one.test") != "b":
            assert time.time() - start < 12
            time.sleep(0.05)
        zone["gone.test"] = ["127.0.0.2"]
        soon(lambda: get("gone.test") == "a", 45)
        # What was there stays if the name is gone, or nobody answers.
        del zone["one.test"]
        dns.silent = True
        time.sleep(7)
        assert get("one.test") == "b"
    r = Gateway({"x": {"endpoints": [{"address": "1.2.3:80"}]}}, [{"backends": to("x")}], start=False).check()
    assert "want an address or a name" in r.stderr, r.stderr
    # By default a backend has to be who the name says.
    zone.update({"api.test": ["127.0.0.2"], "other.test": ["127.0.0.2"]})
    dns.silent = False
    services = {n: {"endpoints": [{"address": f"{n}:{a.port}"}], "tls": {"ca": str(DATA / "roots.pem")}} for n in ("api.test", "other.test")}
    with Gateway(services, [{"matches": [{"path": f"/{n}"}], "backends": to(n)} for n in services], env=env) as g:
        assert g.ask(path="/api.test").body == b"a" and g.ask(path="/other.test").status == 502
        assert "not for other.test" in g.said()


# ---- HTTP/2. interop (go build in interop) and h2spec have to be in bin for some of it.

def tool(name):
    path = DIR / "bin" / name
    if not path.exists():
        raise Skip(f"no bin/{name}")
    return path


def curl(g, *options, scheme="https", path="/", version="--http2"):
    """Returns the status, the version, and the body."""
    if scheme == "http" and version == "--http2":
        version = "--http2-prior-knowledge"
    r = subprocess.run(["curl", "-sS", "-m", "20", version, "--cacert", DATA / "ca.pem", "-w", "\n%{http_code} %{http_version}", *options,
                        f"{scheme}://localhost:{g.http if scheme == 'http' else g.https}{path}"], capture_output=True)
    body, _, end = r.stdout.rpartition(b"\n")
    assert r.returncode == 0, r.stderr
    return *end.decode().split(), body


class Frames:
    """A client that sends frames as it likes. Headers are packed without a table."""
    GREETING = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    def __init__(self, g, settings=b"", tls=False, hello=True):
        self.s = socket.create_connection(("127.0.0.1", g.https if tls else g.http), 10)
        if tls:
            self.s = context(["h2"]).wrap_socket(self.s, server_hostname="localhost")
            assert self.s.selected_alpn_protocol() == "h2"
        self.buf = b""
        if hello:
            self.s.sendall(self.GREETING + self.frame(4, 0, 0, settings))

    @staticmethod
    def frame(kind, flags, stream, body=b""):
        return struct.pack(">I", len(body))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + body

    @staticmethod
    def pack(*headers):
        def text(t):
            t = t if isinstance(t, bytes) else t.encode()
            return (bytes([len(t)]) if len(t) < 127 else b"\x7f" + bytes([(len(t) - 127) % 128 | 128, (len(t) - 127) >> 7 & 127 | 128, (len(t) - 127) >> 14])) + t
        return b"".join(b"\0" + text(k) + text(v) for k, v in headers)

    def ask(self, stream, path="/", method="GET", more=(), end=True, host="localhost"):
        self.send(1, 5 if end else 4, stream, self.pack((":method", method), (":scheme", "http"), (":path", path), (":authority", host), *more))

    def send(self, *a):
        self.s.sendall(self.frame(*a))

    def next(self, *skip):
        """Returns the next frame as kind, flags, stream and body, or None at the end."""
        while True:
            while len(self.buf) < 9 or len(self.buf) < 9 + int.from_bytes(self.buf[:3], "big"):
                try:
                    data = self.s.recv(65536)
                except ConnectionResetError:
                    return None
                if not data:
                    return None
                self.buf += data
            n = int.from_bytes(self.buf[:3], "big")
            f = self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big"), self.buf[9:9 + n]
            self.buf = self.buf[9 + n:]
            if f[0] == 4 and not f[1] & 1:
                self.send(4, 1, 0)
            if f[0] not in (4, 8, *skip):
                return f

    def answer(self, stream):
        """Returns the packed headers and the body of an answer, or the code that the stream was reset with."""
        head, body = None, b""
        while f := self.next():
            assert f[2] in (stream, 0), f
            if f[0] == 3 or f[0] == 7:
                return struct.unpack(">I", f[3][-4:] if f[0] == 3 else f[3][4:8])[0]
            if f[0] == 1:
                head = head or f[3]
            if f[0] == 0:
                body += f[3]
            if f[1] & 1:
                return head, body
        return None


@test("gateway")
def listeners_with_certificates_of_their_own():
    a = Backend("a", keep=True)
    ports = [free_port() for _ in range(3)]
    doors = [{"name": n, "address": f"127.0.0.1:{p}", "protocol": "https"} for n, p in zip(("one", "two", "three"), ports)]
    files = lambda name: {"cert": str(DATA / f"{name}.pem"), "key": str(DATA / f"{name}.key.pem")}
    certs = [{"hosts": ["x.test"]} | files("a"), {"hosts": ["x.test"], "listeners": ["two"]} | files("wild"), {"hosts": ["x.test"], "listeners": ["three", "two"]} | files("default")]

    def shown(port):
        c = ssl.create_default_context()
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), 5) as s, c.wrap_socket(s, server_hostname="x.test") as t:
            return ssl.DER_cert_to_PEM_cert(t.getpeercert(True)).strip()
    want = [(DATA / f"{n}.pem").read_text().strip() for n in ("a", "wild", "default")]
    with Gateway({"a": [a], "gone": {"missing": True}}, [{"matches": [{"path": "/gone"}], "backends": to("gone")}, {"matches": [{"path": "/half"}], "backends": to("a", "gone")}, {"backends": to("a")}], listeners=doors, certificates=certs, log={"access": "off"}) as g:
        for port, pem in zip(ports, want):
            assert pem.startswith(shown(port)), port
        g.reload(certificates=certs[:1])
        assert all(want[0].startswith(shown(p)) for p in ports)
        ask = lambda path: subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", f"https://127.0.0.1:{ports[0]}{path}"], capture_output=True, text=True).stdout
        assert ask("/gone") == "500" and ask("/") == "200" and {ask("/half") for _ in range(30)} == {"200", "500"}
    r = Gateway({"a": [a]}, [{"backends": to("a")}], start=False, certificates=[{"listeners": ["nope"]} | files("a")]).check()
    assert r.returncode and 'certificates[0].listeners: there is no listener "nope"' in r.stderr, r.stderr


@test("gateway")
def clients_behind_proxies():
    a = Backend("a", keep=True)
    rules = [{"matches": [{"path": "/a"}], "backends": to("a")}]

    def said(name="X-Forwarded-For"):
        return [v for k, v in a.seen[-1][2] if k.lower() == name.lower()]
    # Nobody is believed unless the settings say so.
    with Gateway({"a": [a]}, rules, log={"access": "json"}) as g:
        assert g.ask(path="/a", headers={"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}).status == 200
        assert said() == ["127.0.0.1"] and said("X-Forwarded-Proto") == ["http"], a.seen[-1]
        soon(lambda: [x["client"] for x in log_lines(g)] == ["127.0.0.1"])
        # It holds from the next request on, over a connection that is open.
        c = g.client()
        assert g.ask(path="/a", c=c, headers={"X-Forwarded-For": "203.0.113.9"}).status == 200 and said() == ["127.0.0.1"]
        g.reload(clients={"proxies": ["127.0.0.0/8"]})
        for sent, want in (("203.0.113.9", "203.0.113.9"), ("1.1.1.1, 203.0.113.9", "203.0.113.9"), ("203.0.113.9, 127.9.9.9", "203.0.113.9"),
                           ("junk", "127.0.0.1"), ("2001:DB8:0::1", "2001:db8::1"), (None, "127.0.0.1")):
            for scheme, client in (("http", c), ("https", None)):
                r = g.ask(path="/a", scheme=scheme, headers={"X-Forwarded-For": sent} if sent else {}, **({"c": client} if client else {}))
                assert r.status == 200 and said() == [want], (sent, scheme, said())
        soon(lambda: {"203.0.113.9", "2001:db8::1", "127.0.0.1"} <= {x["client"] for x in log_lines(g)})
        g.reload(clients={"proxies": ["10.0.0.0/8"]})
        assert g.ask(path="/a", c=c, headers={"X-Forwarded-For": "203.0.113.9"}).status == 200 and said() == ["127.0.0.1"]
    # What a client says of itself reaches no backend, by any of the names that programs read.
    with Gateway({"a": [a]}, rules, log={"access": "off"}) as g:
        lies = ["X-Real-IP", "Forwarded", "X_Real_IP", "x-real_ip", "X_Forwarded_For", "X-Forwarded_For", "x_forwarded-proto", "X_FORWARDED_HOST", "X-Forwarded-Host"]
        assert g.ask(path="/a", headers={x: "for=6.6.6.6" for x in lies}).status == 200
        assert not [x for x in a.seen[-1][2] if "6.6.6.6" in x[1]] and said("X-Real-IP") == said() == ["127.0.0.1"], a.seen[-1]
        f = Frames(g)
        f.ask(1, "/a", more=[(x.lower(), "6.6.6.6") for x in lies])
        assert f.answer(1)[1] == b"a" and "6.6.6.6" not in str(a.seen[-1]), a.seen[-1]
    # Over HTTP/2 every request can be somebody else's.
    with Gateway({"a": [a]}, rules, log={"access": "off"}, clients={"proxies": ["127.0.0.1"]}) as g:
        f = Frames(g)
        for n in range(1, 21, 2):
            f.ask(n, "/a", more=[("x-forwarded-for", f"203.0.113.{n}")])
            assert f.answer(n)[1] == b"a" and said() == [f"203.0.113.{n}"]


@test("gateway")
def https_at_the_proxy():
    a = Backend("a", keep=True)
    g = Gateway({"a": [a]}, [{"backends": to("a")}], log={"access": "off"}, clients={"proxies": ["127.0.0.1"]}, start=False)
    names = [x["name"] for x in g.conf["listeners"]]
    plain = [x["name"] for x in g.conf["listeners"] if x.get("protocol", "http") == "http"][0]
    safe = [x for x in names if x != plain][0]
    g.conf["routes"] = [{"name": "turn", "listeners": [plain], "rules": [{"redirect": {"scheme": "https"}}]},
                        {"name": "real", "listeners": [safe], "rules": [{"backends": to("a")}]}]
    with g:
        g.start_again()
        assert g.ask().status == 302
        # The proxy has HTTPS towards the client, and must not be sent there again. And the other way round.
        assert g.ask(headers={"X-Forwarded-Proto": "https"}).body == b"a"
        assert [v for k, v in a.seen[-1][2] if k.lower() == "x-forwarded-proto"] == ["https"]
        assert g.ask(scheme="https").body == b"a"
        assert g.ask(scheme="https", headers={"X-Forwarded-Proto": "http"}).status == 302


@test("gateway")
def proxy_protocol():
    a = Backend("a", keep=True)
    g = Gateway({"a": [a]}, [{"backends": to("a"), "deny": ["198.51.100.0/24"]}], log={"access": "json"}, clients={"proxies": ["127.0.0.1", "10.0.0.0/8"]}, start=False)
    for x in g.conf["listeners"]:
        x["proxy_protocol"] = True

    def two(ip, command=0x21, more=b""):
        body = (socket.inet_pton(socket.AF_INET6, ip) + bytes(16) if ":" in ip else socket.inet_aton(ip) + bytes(4)) + b"\1\2\3\4" + more
        return b"\r\n\r\n\0\r\nQUIT\n" + bytes([command, 0x21 if ":" in ip else 0x11]) + struct.pack(">H", len(body)) + body

    def ask(first, port, tls=False, slowly=False, headers=b""):
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            data = first + (b"" if tls else b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n" + headers + b"\r\n")
            for part in ([bytes([x]) for x in data] if slowly else [data]):
                s.sendall(part)
                if slowly:
                    time.sleep(0.002)
            if tls:
                s = context().wrap_socket(s, server_hostname="localhost")
                s.sendall(b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
            out = b""
            try:
                while x := s.recv(65536):
                    out += x
            except OSError:
                pass
            return out
    client = lambda: [v for k, v in a.seen[-1][2] if k.lower() == "x-forwarded-for"]
    with g:
        g.start_again()
        one = b"PROXY TCP4 203.0.113.9 127.0.0.1 5000 443\r\n"
        for tls, port in ((False, g.http), (True, g.https)):
            for first, want in ((one, "203.0.113.9"), (b"PROXY TCP6 2001:db8::9 ::1 1 2\r\n", "2001:db8::9"), (two("203.0.113.8"), "203.0.113.8"),
                                (two("2001:db8::8", more=b"\3\0\4abcd"), "2001:db8::8"), (b"PROXY UNKNOWN\r\n", "127.0.0.1"), (two("9.9.9.9", 0x20), "127.0.0.1")):
                for slowly in (False, True):
                    got = ask(first, port, tls, slowly)
                    assert got.startswith(b"HTTP/1.1 200") and client() == [want], (first, tls, slowly, got, client())
        # The balancer names the CDN, and that names the client.
        ask(b"PROXY TCP4 10.1.1.1 127.0.0.1 5000 80\r\n", g.http, headers=b"X-Forwarded-For: 203.0.113.77\r\n")
        assert client() == ["203.0.113.77"]
        ask(one, g.http, headers=b"X-Forwarded-For: 203.0.113.77\r\n")
        assert client() == ["203.0.113.9"], "a client that comes over the balancer claims to be somebody else"
        assert ask(b"PROXY TCP4 198.51.100.7 127.0.0.1 1 2\r\n", g.http).startswith(b"HTTP/1.1 403")
        seen = len(a.seen)
        for junk in (b"", b"PROXY TCP4 junk 1.1.1.1 1 2\r\n", b"PROXY " + b"x" * 200, two("1.1.1.1", 0x31), two("1.1.1.1")[:14] + b"\xff\xff" + bytes(20), os.urandom(50)):
            assert ask(junk, g.http) == b"", junk
        assert len(a.seen) == seen
        # From anybody but a proxy of ours it is worth nothing.
        g.reload(clients={"proxies": ["10.0.0.0/8"]})
        assert ask(one, g.http) == b""
    g = Gateway({"a": [a]}, [{"backends": to("a")}], start=False)
    g.conf["listeners"][0]["proxy_protocol"] = True
    g.write()
    r = g.check()
    assert r.returncode and "listeners[0].proxy_protocol: needs clients.proxies" in r.stderr, r.stderr


@test("gateway")
def who_may_come_in():
    a = Backend("a", keep=True)
    rules = [{"matches": [{"path": "/in"}], "allow": ["203.0.113.0/24", "2001:db8::/32"], "backends": to("a")},
             {"matches": [{"path": "/out"}], "deny": ["203.0.113.7"], "backends": to("a")},
             {"matches": [{"path": "/both"}], "allow": ["203.0.113.0/24"], "deny": ["203.0.113.7"], "backends": to("a")},
             {"matches": [{"path": "/me"}], "allow": ["127.0.0.1"], "backends": to("a")}, {"backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}, clients={"proxies": ["127.0.0.1"]}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            for path, client, want in (("/in", "203.0.113.7", 200), ("/in", "2001:db8::5", 200), ("/in", "198.51.100.1", 403), ("/out", "203.0.113.7", 403), ("/out", "203.0.113.8", 200),
                                       ("/both", "203.0.113.7", 403), ("/both", "203.0.113.8", 200), ("/both", "8.8.8.8", 403), ("/", "8.8.8.8", 200), ("/in/x", "8.8.8.8", 403)):
                assert g.ask(path=path, c=c, headers={"X-Forwarded-For": client}).status == want, (path, client)
            assert g.ask(path="/me", c=c).status == 200 and g.ask(path="/in", c=c).status == 403
        seen = len(a.seen)
        assert g.ask(path="/in", method="POST", body=b"x" * 100000).status == 403 and len(a.seen) == seen
        soon(lambda: any(x["status"] == 403 and x["problem"] == "the client is not allowed" and x["client"] == "8.8.8.8" for x in log_lines(g)))
    for bad in (["10.0.0.0/33"], ["here"], []):
        g = Gateway({"a": [a]}, [{"allow": bad, "backends": to("a")}], start=False)
        r = g.check()
        assert r.returncode and "routes[0].rules[0].allow: " in r.stderr, r.stderr


@test("gateway")
def bodies_have_a_limit():
    a, b = Secure(said="a"), Backend("b", keep=True)
    rules = [{"matches": [{"path": "/small"}], "body_bytes": 1000, "backends": to("a")}, {"matches": [{"path": "/b"}], "body_bytes": 1000, "backends": to("b")}, {"backends": to("a")}]
    with Gateway({"a": over_tls(a), "b": [b]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            for size, want in ((0, 200), (1000, 200), (1001, 413), (5000000, 413)):
                r = g.ask(path="/small", scheme=scheme, method="POST", body=b"x" * size)
                assert r.status == want, (scheme, size, r.status)
            assert g.ask(path="/", scheme=scheme, method="POST", body=b"x" * 5000000).status == 200
            # Nobody says how long it is.
            for size, bad in ((1000, False), (1001, True), (300000, True)):
                pieces = [b"y" * 500] * (size // 500) + ([b"y" * (size % 500)] if size % 500 else [])
                c = g.client(scheme)
                c.request("POST", "/b", body=iter(pieces), headers={"Host": "h", "Transfer-Encoding": "chunked"}, encode_chunked=True)
                status = c.getresponse().status
                assert (status == 413) == bad, (scheme, size, status)
        for tls in (False, True):
            f = Frames(g, tls=tls)
            for n, (path, pieces, bad) in enumerate((("/b", [500, 500], False), ("/b", [500, 501], True), ("/b", [900] * 40, True), ("/small", [600, 600], True), ("/b", [10], False))):
                f.ask(2 * n + 1, path, "POST", end=False)
                for i, size in enumerate(pieces):
                    f.send(0, int(i == len(pieces) - 1), 2 * n + 1, b"z" * size)
                got = f.answer(2 * n + 1)
                assert isinstance(got, tuple) and got[1].startswith(b"413") == bad, (tls, path, pieces, got)
        soon(lambda: any(x["status"] == 413 and x["problem"] == "the request body is too large" for x in log_lines(g)))


def basic(name, password):
    return {"Authorization": "Basic " + base64.b64encode(f"{name}:{password}".encode()).decode()}


def user(name, password, cost=5):
    if not cost:
        out = subprocess.run(["openssl", "passwd", "-apr1", password], capture_output=True, text=True, check=True).stdout.strip()
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt
        out = crypt.crypt(password, f"$2b${cost:02}$" + "abcdefghijklmnopqrstu.")
    return f"{name}:{out}\n"


@test("gateway")
def passwords():
    a = Backend("a", keep=True)
    file = DATA / "users"
    file.write_text("# who may come in\n\n" + user("ann", "open sesame") + user("bob", "p\u00e4ss:w\u00f6rd") + user("carl", "third", 0) + user("ann", "second entry"))
    rules = [{"matches": [{"path": "/open"}], "backends": to("a")}, {"password": {"file": str(file), "realm": "The back room"}, "backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            r = g.ask(c=c)
            assert r.status == 401 and r.headers["WWW-Authenticate"] == 'Basic realm="The back room", charset="UTF-8"', r.headers
            for name, word in (("ann", "open sesame"), ("bob", "p\u00e4ss:w\u00f6rd"), ("carl", "third")):
                for _ in range(2):
                    r = g.ask(c=c, headers=basic(name, word) | {"X-Mine": "1"})
                    assert r.status == 200 and "authorization" not in [k.lower() for k, _ in a.seen[-1][2]], (name, r.status)
            seen = len(a.seen)
            for name, word in (("ann", "open sesame "), ("ann", ""), ("ann", "second entry"), ("bob", "open sesame"), ("dora", "open sesame"), ("", ""), ("ANN", "open sesame"), ("ann", "x" * 2000)):
                assert g.ask(c=c, headers=basic(name, word)).status == 401, (name, word)
            for junk in ("Basic", "Basic ", "Basic !!!!", "Basic YW5u", "Bearer abc", "basic", "", "Basic " + "A" * 3000):
                assert g.ask(c=c, headers={"Authorization": junk}).status == 401, junk
            assert len(a.seen) == seen
            assert g.ask(c=c, path="/open").status == 200
            assert g.ask(scheme=scheme, method="POST", body=b"x" * 100000).status == 401
        f = Frames(g)
        f.ask(1)
        assert f.answer(1)[1].startswith(b"401")
        f.ask(3, more=[("authorization", basic("ann", "open sesame")["Authorization"])])
        assert f.answer(3)[1] == b"a"
        # A new password counts from the reload on, and the old one no more.
        file.write_text(user("ann", "changed"))
        assert g.ask(headers=basic("ann", "open sesame")).status == 200
        g.reload()
        assert [g.ask(headers=basic("ann", x)).status for x in ("open sesame", "changed")] == [401, 200]
        # Guessing keeps nobody else waiting, and is not taken in without end.
        file.write_text(user("ann", "open sesame", 12))
        g.reload()
        got = collections.Counter()

        def guess(n):
            try:
                got[g.ask(headers=basic("ann", f"guess {n}")).status] += 1
            except (OSError, http.client.HTTPException):  # The test is over.
                pass
        threads = [threading.Thread(target=guess, args=(n,), daemon=True) for n in range(60)]
        for t in threads:
            t.start()
        time.sleep(0.3)
        slowest = 0
        for _ in range(300):
            start = time.time()
            assert g.ask(path="/open").status == 200
            slowest = max(slowest, time.time() - start)
        assert slowest < 0.25 and got[503] > 10, (slowest, got)
    for text, why in (("ann", "line 1: want a name"), ("ann:secret", "line 1: want a hash"), ("\n:x", "line 2: want a name"), ("", "there is nobody in it"), ("ann:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=", "want a hash"),
                      (user("a", "b").strip() + "x", "want a hash")):
        file.write_text(text)
        g = Gateway({"a": [a]}, rules, start=False)
        r = g.check()
        assert r.returncode and why in r.stderr and "rules[1].password.file" in r.stderr, (text, r.stderr)


@test("gateway")
def no_way_around_a_path():
    a, b = Backend("admin", keep=True), Backend("open", keep=True)
    (DATA / "users").write_text(user("ann", "open sesame"))
    guard = {"password": {"file": str(DATA / "users")}}
    rules = [{"matches": [{"path": "/admin"}], "backends": to("a")} | guard, {"matches": [{"path": "/admin/health"}], "backends": to("b")}, {"backends": to("b")}]
    ways = ["/admin", "/admin/", "/admin/x", "//admin", "/x/../admin", "/./admin", "/%61dmin", "/%61%64min/x", "/x/%2e%2e/admin", "/x/..%2fadmin", "/x%2f..%2fadmin", "/admin%2f", "/admin;x", "/;x/admin", "/x/..;/admin",
            "/x\\..\\admin", "/x%5c..%5cadmin", "/%2fadmin", "/%2F%2Fadmin", "/../admin", "/admin/health/../x", "/admin/health/..%2fx", "/admin/health%2f..", "/admin//health", "/admin/%2e", "/admin/..%2fx", "/admin/x/..%2f..%2fy"]
    with Gateway({"a": [a], "b": [b]}, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            for path in ways:
                r = g.ask(path=path, c=c)
                assert r.status in (400, 401), (path, r.status, r.body)
            assert not a.seen
            # What is the same is passed on in the usual form.
            for path, there in (("/x/../admin/%7eann?q=/../%61", "/admin/~ann?q=/../%61"), ("/admin/./x/", "/admin/x/")):
                assert g.ask(path=path, c=c, headers=basic("ann", "open sesame")).body == b"admin" and a.seen[-1][1] == there, a.seen[-1]
            # Everybody else may write what they like, as long as it leads nowhere else.
            for path in ("/@npm%2fpackage", "/a//b", "/a;v=1/b", "/projects/a%2Fb/files/x%2Fy.txt", "/adminx", "/admin/health", "/caf%C3%A9", "/%", "/a%20b", "/.well-known/x", "/a..b", "/a%5cb"):
                assert g.ask(path=path, c=c).body == b"open" and b.seen[-1][1] == path, (path, b.seen[-1])
            a.seen.clear()
        f = Frames(g)
        for n, path in enumerate(ways):
            f.ask(2 * n + 1, path)
            got = f.answer(2 * n + 1)
            assert isinstance(got, tuple) and got[1][:3] in (b"400", b"401"), (path, got)
        assert not a.seen
        soon(lambda: any(x["problem"] == "the path can be read in two ways" for x in log_lines(g)))


@test("gateway")
def other_sites():
    a = Backend("a", keep=True)
    (DATA / "users").write_text(user("ann", "open sesame"))
    cors = {"origins": ["https://app.test", "https://*.good.test"], "credentials": True, "expose": ["X-Total"], "max_age_s": 60}
    rules = [{"matches": [{"path": "/any"}], "cors": {"origins": ["*"], "methods": ["GET"], "headers": ["X-One"]}, "backends": to("a")},
             {"matches": [{"path": "/every"}], "cors": {"origins": ["*"], "methods": ["*"], "headers": ["*"], "expose": ["*"], "credentials": True, "trust_every_site": True}, "backends": to("a")},
             {"matches": [{"path": "/ports"}], "cors": {"origins": ["https://*", "http://*:81", "http://one.test:80"], "headers": [], "expose": ["*"]}, "backends": to("a")},
             {"matches": [{"path": "/none"}], "backends": to("a")}, {"cors": cors, "password": {"file": str(DATA / "users")}, "deny": ["203.0.113.0/24"], "backends": to("a")}]
    ours = lambda r: {k.lower(): v for k, v in r.headers.items() if k.lower().startswith("access-control-")}
    with Gateway({"a": [a]}, rules, log={"access": "off"}, clients={"proxies": ["127.0.0.1"]}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            ask = lambda path, origin, method="GET", **more: g.ask(method, path, c=c, headers={"Origin": origin} | {k.replace("_", "-"): v for k, v in more.items()})
            wants = {"Access-Control-Request-Method": "PUT", "Access-Control-Request-Headers": "x-a, x-b"}
            seen = len(a.seen)
            for origin in ("https://app.test", "https://x.good.test", "https://a.b.good.test"):
                r = ask("/x", origin, "OPTIONS", **wants)
                assert r.status == 204 and r.body == b"" and r.headers["Vary"] == "Origin" and ours(r) == {"access-control-allow-origin": origin, "access-control-allow-credentials": "true", "access-control-expose-headers": "X-Total",
                    "access-control-allow-methods": "GET, HEAD, POST, PUT, PATCH, DELETE", "access-control-max-age": "60", "access-control-allow-headers": "x-a, x-b"}, (r.status, r.headers)
                # A page has to see why it was refused.
                r = ask("/x", origin)
                assert r.status == 401 and ours(r)["access-control-allow-origin"] == origin, r.headers
                r = ask("/x", origin, **basic("ann", "open sesame"))
                assert r.status == 200 and ours(r) == {"access-control-allow-origin": origin, "access-control-allow-credentials": "true", "access-control-expose-headers": "X-Total"} and r.headers["Vary"] == "Origin"
            seen = len(a.seen)
            for origin in ("https://evil.test", "http://app.test", "https://app.test.evil.test", "https://good.test", "https://evil.test/.good.test", "https://evil.test?.good.test", "https://.good.test", "https://a:1.good.test", "null", "https://APP.test:8443", ""):
                r = ask("/x", origin, "OPTIONS", **wants)
                assert r.status == 204 and not ours(r), (origin, r.headers)
                assert not ours(ask("/x", origin, **basic("ann", "open sesame"))), origin
            r = ask("/any/x", "https://evil.test", "OPTIONS", **wants)
            assert ours(r) == {"access-control-allow-origin": "*", "access-control-allow-methods": "GET", "access-control-max-age": "600", "access-control-allow-headers": "X-One"} and "Vary" not in r.headers, r.headers
            assert ours(ask("/any/x", "https://evil.test")) == {"access-control-allow-origin": "*"}
            # With credentials a star is nothing that browsers take.
            r = ask("/every/x", "https://evil.test:1", "OPTIONS", **wants)
            assert r.headers["Vary"] == "Origin" and ours(r) == {"access-control-allow-origin": "https://evil.test:1", "access-control-allow-credentials": "true", "access-control-allow-methods": "PUT", "access-control-max-age": "600", "access-control-allow-headers": "x-a, x-b"}, r.headers
            for origin, good in (("https://a.b.test", True), ("https://a.test:8443", False), ("http://a.test:81", True), ("http://a.test", False), ("http://one.test", True)):
                r = ask("/ports/x", origin, "OPTIONS", **wants)
                assert ours(r) == ({"access-control-allow-origin": origin, "access-control-expose-headers": "*", "access-control-allow-methods": "GET, HEAD, POST, PUT, PATCH, DELETE", "access-control-max-age": "600"} if good else {}), (origin, r.headers)
            assert ask("/x", "https://app.test", "OPTIONS", **wants, X_Forwarded_For="203.0.113.5").status == 403
            # Without the question it is an ordinary request.
            assert ask("/none", "https://app.test", "OPTIONS", **wants).status != 204 and ask("/x", "https://app.test", "OPTIONS").status == 401
        f = Frames(g)
        f.ask(1, "/any/x", "OPTIONS", more=[("origin", "https://a.test"), ("access-control-request-method", "GET")])
        head, body = f.answer(1)
        assert body == b"", body
    for change, why in (({"origins": []}, "cors.origins"), ({"origins": ["*"]}, "every site could act"), ({"origins": ["app.test"]}, "is no origin"), ({"origins": ["https://a.*.test"]}, "is no origin"), ({"origins": ["https://app.test/"]}, "is no origin"),
                        ({"methods": ["G T"]}, "cors.methods"), ({"expose": ["a\r\nb"]}, "cors.expose")):
        r = Gateway({"a": [a]}, [{"cors": cors | change, "backends": to("a")}], start=False).check()
        assert r.returncode and why in r.stderr, r.stderr


@test("gateway")
def one_endpoint_for_each_client():
    many, new = [Backend(x, keep=True) for x in "abcd"], Backend("n", keep=True)
    sticky = lambda *b, **more: {"endpoints": [endpoint(x.port) for x in b], "sticky": {"cookie": "stay"} | more}
    with Gateway({"old": sticky(*many, max_age_s=600), "new": sticky(new), "free": [many[0], many[1]]}, [{"matches": [{"path": "/free"}], "backends": to("free")}, {"matches": [{"path": "/split"}], "backends": [{"service": "old", "weight": 1}, {"service": "new", "weight": 1}]}, {"backends": to("old")}], log={"access": "off"}) as g:
        first = collections.Counter()
        for scheme in ("http", "https"):
            for n in range(40):
                r = g.ask(scheme=scheme, path="/")
                cookie = r.headers["Set-Cookie"]
                mark = re.fullmatch(r"stay=([0-9a-f]{16}); Path=/; HttpOnly; SameSite=Lax; Max-Age=600" + ("; Secure" if scheme == "https" else ""), cookie)
                assert mark, cookie
                first[r.body] += 1
                for _ in range(5):
                    again = g.ask(scheme=scheme, headers={"Cookie": f"x=1; stay={mark[1]}; staying=2"})
                    assert again.body == r.body and "Set-Cookie" not in again.headers, (r.body, again.body)
        assert len(first) == 4, first
        assert "Set-Cookie" not in g.ask(path="/free").headers
        with socket.create_connection(("127.0.0.1", g.http), 5) as s:
            s.sendall(b"GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n")
            head = s.recv(1000)
            assert head.startswith(b"HTTP/1.1 101") and b"Set-Cookie: stay=" in head, head
        # What nobody gave out is worth nothing.
        for bad in ("stay=", "stay=ffffffffffffffff", "stay", "stay=" + "a" * 3000, "nostay=" + mark[1]):
            assert "Set-Cookie" in g.ask(headers={"Cookie": bad}).headers, bad
        # If the endpoint doesn't answer, or is gone, another one takes over for good.
        nobody = free_port()
        g.conf["services"]["old"]["endpoints"].append(endpoint(nobody))
        g.reload()
        away = hashlib.sha256(f"pleb-gateway 127.0.0.1:{nobody}".encode()).hexdigest()[:16]
        r = g.ask(headers={"Cookie": f"stay={away}"})
        assert r.status == 200 and "Set-Cookie" in r.headers, (r.status, r.headers)
        g.conf["services"]["old"]["endpoints"] = [endpoint(b.port) for b in many if b.name.encode() != r.body]
        g.reload()
        r2 = g.ask(headers={"Cookie": r.headers["Set-Cookie"].split(";")[0]})
        assert r2.status == 200 and r2.body != r.body and "Set-Cookie" in r2.headers, (r2.status, r2.body)
        # Of two versions a client sees one.
        for _ in range(20):
            r = g.ask(path="/split")
            if "Set-Cookie" in r.headers:
                cookie = r.headers["Set-Cookie"].split(";")[0]
                assert {g.ask(path="/split", headers={"Cookie": cookie}).body for _ in range(6)} == {r.body}


class Pages(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Gives answers as the path asks: /how/type/size, where how is length, chunks, close, slow or cut."""
    daemon_threads = True

    def __init__(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                how, kind, size = self.path.split("?")[0].strip("/").split("/")
                body = Pages.body(int(size))
                self.send_response(200)
                self.send_header("Content-Type", {"json": "application/json", "html": "text/html; charset=utf-8", "png": "image/png", "events": "text/event-stream", "problem": "application/problem+json"}[kind])
                self.send_header("ETag", '"abc"')
                self.send_header("Accept-Ranges", "bytes")
                for item in filter(None, (self.path + "?").split("?")[1].split("&")):
                    self.send_header(*item.split("="))
                if how in ("length", "cut"):
                    self.send_header("Content-Length", str(len(body)))
                elif how == "close":
                    self.close_connection = True
                    self.send_header("Connection", "close")
                else:
                    self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                if self.command == "HEAD":
                    return
                if how == "cut":
                    self.wfile.write(body[:len(body) // 2])
                    self.close_connection = True
                elif how in ("length", "close"):
                    self.wfile.write(body)
                else:
                    step = 3 if how == "slow" else 5000
                    for i in range(0, len(body), step):
                        part = body[i:i + step]
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                        self.wfile.flush()
                        if how == "slow":
                            time.sleep(0.2)
                    self.wfile.write(b"0\r\n\r\n")
            do_HEAD = do_GET

            def log_message(self, *_):
                pass
        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, *_):
        pass

    @staticmethod
    def body(size):
        return (b'{"name":"value","number":12345,"list":[1,2,3],"text":"some words that come again"}\n' * (size // 80 + 1))[:size]


@test("gateway")
def compression():
    pages = Pages()
    services = {"p": {"endpoints": [endpoint(pages.port)]}}
    rules = [{"matches": [{"path": "/plain"}], "rewrite": {"prefix": "/"}, "backends": to("p")}, {"compress": True, "backends": to("p"), "response_headers": {"set": {"X-Ours": "1"}}}]
    takes = {"Accept-Encoding": "br, gzip"}
    with Gateway(services, rules, log={"access": "json"}) as g:
        for scheme in ("http", "https"):
            c = g.client(scheme)
            for how in ("length", "chunks", "close"):
                for size in (1000, 5000, 100000, 3000000):
                    r = g.ask(path=f"/{how}/json/{size}", c=c, headers=takes)
                    assert r.headers["Content-Encoding"] == "gzip" and r.headers["Vary"] == "Accept-Encoding" and r.headers["ETag"] == 'W/"abc"' and r.headers["X-Ours"] == "1" and "Content-Length" not in r.headers and "Accept-Ranges" not in r.headers, (how, size, r.headers)
                    assert gzip.decompress(r.body) == Pages.body(size) and len(r.body) < size * 0.5, (how, size, len(r.body))
            for path, headers in (("/length/json/5000", {}), ("/length/json/5000", {"Accept-Encoding": "gzip;q=0"}), ("/length/json/999", takes), ("/length/png/5000", takes), ("/chunks/events/5000", takes), ("/length/json/5000?Content-Encoding=br", takes),
                                  ("/length/json/5000?Cache-Control=public,no-transform", takes), ("/length/json/5000?Content-Range=x", takes), ("/plain/length/json/5000", takes)):
                r = g.ask(path=path, c=c, headers=headers)
                assert r.headers.get("Content-Encoding") in (None, "br") and r.body == Pages.body(len(r.body)) and r.headers["ETag"] == '"abc"', (path, r.headers)
                assert ("Vary" in r.headers) == ("plain" not in path), path
            assert g.ask(path="/length/problem/5000", c=c, headers=takes).headers["Content-Encoding"] == "gzip"
            r = g.ask("HEAD", "/length/json/5000", c=c, headers=takes)
            assert r.status == 200 and r.body == b""
            # What is there is sent on, and doesn't wait for the rest.
            c = g.client(scheme)
            start = time.time()
            c.request("GET", "/slow/html/30", headers=takes)
            r = c.getresponse()
            first = zlib.decompressobj(31).decompress(r.read1())
            assert first == Pages.body(30)[:len(first)] and first and time.time() - start < 1, (first, time.time() - start)
            c.close()
            # A body that breaks off must not look whole.
            try:
                r = g.ask(path="/cut/json/100000", scheme=scheme, headers=takes)
                raise AssertionError(f"{len(r.body)} bytes look whole")
            except (OSError, http.client.HTTPException):
                pass
        out = subprocess.run(["curl", "-sS", "--compressed", "--http2", "--cacert", DATA / "ca.pem", f"https://localhost:{g.https}/chunks/html/200000"], capture_output=True)
        assert out.stdout == Pages.body(200000), out.stderr
        for path in ("/length/json/100000", "/close/json/100000", "/chunks/json/2500"):
            f = Frames(g, struct.pack(">HI", 4, 10000000))
            f.send(8, 0, 0, struct.pack(">I", 10000000))
            f.ask(1, path, more=[("accept-encoding", "gzip")])
            head, body = f.answer(1)
            assert gzip.decompress(body) == Pages.body(int(path.split("/")[-1])), path
        # HTTP/1.0 has no chunks, and gets it as it is.
        with socket.create_connection(("127.0.0.1", g.http), 5) as s:
            s.sendall(b"GET /length/json/5000 HTTP/1.0\r\nHost: h\r\nAccept-Encoding: gzip\r\n\r\n")
            data = b""
            while x := s.recv(65536):
                data += x
            assert data.endswith(Pages.body(5000)) and b"Content-Encoding" not in data
        # Large answers hold nobody up for long.
        many = [threading.Thread(target=lambda: g.ask(path="/length/json/20000000", headers=takes), daemon=True) for _ in range(8)]
        for t in many:
            t.start()
        waits = []
        while any(t.is_alive() for t in many):
            start = time.time()
            assert g.ask(path="/plain/length/json/10").status == 200
            waits.append(time.time() - start)
        # On a small machine that others use as well, a single one may wait longer.
        waits.sort()
        most = waits[len(waits) * 9 // 10]
        print(f"      8 answers of 20 MB at once: 9 of 10 other requests wait {most * 1000:.0f} ms at most, and the slowest of {len(waits)} waits {waits[-1] * 1000:.0f} ms")
        assert most < 0.5 and waits[-1] < 3, waits[-10:]


class Portal(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """A login service. mode says how it refuses: as nginx wants it, or with a way to the page as Traefik does."""
    daemon_threads = True

    def __init__(self, mode="401", host="127.0.0.1"):
        self.mode, self.seen, self.body = mode, [], b""
        portal = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                if portal.mode == "gone":
                    self.connection.close()
                    raise ConnectionError
                portal.seen.append((self.path, dict(self.headers.items())))
                cookie = self.headers.get("Cookie", "")
                if "session=good" in cookie:
                    self.send_response(200)
                    self.send_header("Remote-User", "ann")
                    self.send_header("Remote-Groups", "admins,users")
                    self.send_header("X-Secret", "for the gateway only")
                    self.send_header("Set-Cookie", "session=good; renewed")
                elif portal.mode == "302":
                    self.send_response(302)
                    self.send_header("Location", "https://login.test/?rd=there")
                    self.send_header("Set-Cookie", "state=1")
                else:
                    self.send_response(int(portal.mode))
                    self.send_header("X-Why", "no session")
                self.send_header("Content-Length", str(len(portal.body)))
                self.end_headers()
                self.wfile.write(portal.body)

            def log_message(self, *_):
                pass
        super().__init__((host, 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def handle_error(self, *_):
        pass


@test("gateway")
def login_services():
    a, portal = Backend("a", keep=True), Portal()
    login = {"service": "portal", "path": "/api/verify?x=1", "headers": ["Remote-User", "Remote-Groups"]}
    rules = [{"login": login, "backends": to("a"), "response_headers": {"set": {"X-Ours": "1"}}}]
    services = {"a": [a], "portal": {"endpoints": [endpoint(portal.port)]}}
    good = {"Cookie": "session=good"}
    with Gateway(services, rules, log={"access": "off"}) as g:
        for scheme in ("http", "https"):
            for body in (b"", b"welcome" * 3000):
                portal.body = body
                c = g.client(scheme)
                for method, data in (("GET", None), ("POST", b"y" * 200000), ("HEAD", None), ("GET", None)):
                    r = g.ask(method, "/x/y?z=%20", c=c, scheme=scheme, body=data, headers=good | {"Remote-User": "root", "remote-groups": "all", "X-Original-URL": "lie", "Other": "2"})
                    assert r.status in (200, 501) and r.headers["Set-Cookie"] == "session=good; renewed" and r.headers["X-Ours"] == "1", (method, r.status, r.headers)
                    there = [(k.lower(), v) for k, v in a.seen[-1][2]]
                    assert [v for k, v in there if k.startswith("remote-")] == ["ann", "admins,users"] and ("other", "2") in there and "x-secret" not in dict(there), there
                    path, asked = portal.seen[-1]
                    assert path == "/api/verify?x=1" and asked["X-Original-URL"] == f"{scheme}://localhost/x/y?z=%20" and asked["X-Original-Method"] == asked["X-Forwarded-Method"] == method, asked
                    assert asked["X-Forwarded-Uri"] == "/x/y?z=%20" and asked["Host"] == asked["X-Forwarded-Host"] == "localhost" and asked["X-Forwarded-Proto"] == scheme and asked["X-Real-IP"] == "127.0.0.1"
                    assert "Content-Length" not in asked and "Transfer-Encoding" not in asked and asked["Cookie"] == "session=good"
                seen = len(a.seen)
                for method, data in (("GET", None), ("HEAD", None), ("GET", None), ("POST", b"y" * 200000)):
                    r = g.ask(method, "/x", scheme=scheme, body=data, headers={"Cookie": "session=bad"}, c=c)
                    assert r.status == 401 and r.headers["X-Why"] == "no session" and r.body == (b"" if method == "HEAD" else body), (method, r.status, r.body[:50])
                assert len(a.seen) == seen
        portal.body = b"go"
        portal.mode = "302"
        r = g.ask()
        assert r.status == 302 and r.headers["Location"] == "https://login.test/?rd=there" and r.headers["Set-Cookie"] == "state=1" and r.body == b"go"
        f = Frames(g)
        f.ask(1, "/x")
        assert f.answer(1)[1] == b"go"
        f.ask(3, "/x", more=[("cookie", "session=good")])
        assert f.answer(3)[1] == b"a"
        portal.mode = "500"
        assert g.ask().status == 500
        # With a page to sign in at, a 401 turns into the way there.
        portal.mode = "401"
        g.conf["routes"][0]["rules"][0]["login"] = login | {"signin": "https://login.test/start"}
        g.reload()
        r = g.ask(path="/a b".replace(" ", "%20") + "?c=d&e=/")
        assert r.status == 302 and r.headers["Location"] == "https://login.test/start?rd=http%3A%2F%2Flocalhost%2Fa%2520b%3Fc%3Dd%26e%3D%2F", r.headers
        portal.mode = "403"
        assert g.ask().status == 403
        # A service that is not there lets nobody in.
        portal.mode = "401"
        while g.ask(headers=good).status == 200 and len(portal.seen) < 200:
            pass
        assert len(portal.seen) >= 200
        # First it takes connections and says nothing, which goes for those that were kept as well, and then not even that.
        portal.mode = "gone"
        for closed in (False, True):
            if closed:
                portal.shutdown()
                portal.server_close()
            seen, asked, start = len(a.seen), len(portal.seen), time.time()
            got = [g.ask(headers=good).status for _ in range(30)]
            assert set(got) <= {502, 503} and len(a.seen) == seen and len(portal.seen) == asked and time.time() - start < 5, got
    for change, why in (({"service": "nobody"}, "login.service: there is no service"), ({"path": "x"}, "login.path"), ({"headers": ["a b"]}, "login.headers"), ({"headers": ["Host"]}, "writes this header itself"), ({"signin": "login.test"}, "login.signin")):
        g = Gateway(services, [{"login": login | change, "backends": to("a")}], start=False)
        r = g.check()
        assert r.returncode and why in r.stderr, r.stderr


@test("gateway")
def not_too_often():
    a = Backend("a", keep=True)
    rules = [{"matches": [{"path": "/few"}], "rate": {"per_second": 5, "burst": 10}, "backends": to("a")}, {"matches": [{"path": "/minute"}], "rate": {"per_minute": 3}, "backends": to("a")}, {"backends": to("a")}]
    with Gateway({"a": [a]}, rules, log={"access": "json"}, clients={"proxies": ["127.0.0.1"]}) as g:
        def ask(path, client, c=None):
            return g.ask(path=path, c=c, headers={"X-Forwarded-For": client})
        # It counts over all connections, and so over all threads.
        got = [ask("/few", "203.0.113.1").status for _ in range(40)]
        assert 11 <= got.count(200) <= 14 and set(got) == {200, 429} and got[:11] == [200] * 11, got
        assert ask("/few", "203.0.113.2").status == 200 and ask("/", "203.0.113.1").status == 200
        time.sleep(1)
        got = [ask("/few", "203.0.113.1").status for _ in range(20)]
        assert 5 <= got.count(200) <= 8, got
        c = g.client()
        got = [ask("/minute", "203.0.113.1", c) for _ in range(6)]
        assert [r.status for r in got] == [200] * 4 + [429] * 2 and 15 <= int(got[-1].headers["Retry-After"]) <= 20, got[-1].headers
        # Whoever has one address of IPv6 has them all, up to the network.
        got = [ask("/minute", f"2001:db8::{n:x}", c).status for n in range(6)]
        assert got == [200] * 4 + [429] * 2 and ask("/minute", "2001:db8:0:1::1", c).status == 200, got
        # A reload gives nobody a new start.
        g.reload()
        assert ask("/minute", "203.0.113.1").status == 429
        soon(lambda: any(x["status"] == 429 and x["problem"] == "the client asks too often" for x in log_lines(g)))
        # Many clients take little memory.
        for n in range(30000):
            assert ask("/few", f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}", c).status == 200
        rss = int(re.search(r"VmRSS:\s+(\d+)", pathlib.Path(f"/proc/{g.proc.pid}/status").read_text())[1])
        assert rss < 60000, rss
    for rate, why in (({}, "set this or per_minute"), ({"per_second": 1, "per_minute": 1}, "set this or per_minute"), ({"per_second": 0}, "from 1 to"), ({"per_second": 1, "burst": -1}, "burst")):
        r = Gateway({"a": [a]}, [{"rate": rate, "backends": to("a")}], start=False).check()
        assert r.returncode and why in r.stderr, r.stderr


@test("http2")
def conformance():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], log={"access": "off"}) as g:
        for options, most in ((["-p", str(g.http)], 1), (["-t", "-k", "-p", str(g.https)], 0)):
            r = subprocess.run([tool("h2spec"), "-h", "localhost", "-o", "3", *options], capture_output=True, text=True)
            passed, failed = map(int, re.search(r"(\d+) passed, \d+ skipped, (\d+) failed", r.stdout).groups())
            # On a port for both versions, a wrong greeting can only be taken for a bad request of HTTP/1.1.
            assert passed >= 144 and failed <= most and (not failed or "Sends invalid connection preface" in r.stdout), r.stdout[r.stdout.find("Failures"):]


@test("http2")
def grpc():
    interop = tool("interop")
    ports = [free_port(), free_port()]
    servers = [subprocess.Popen([interop, "server", f"127.0.0.1:{ports[0]}"]),
               subprocess.Popen([interop, "server", f"127.0.0.1:{ports[1]}", DATA / "chain-ec.pem", DATA / "chain-ec.key.pem"])]
    try:
        for p in ports:
            wait_for(p)
        for port, tls in zip(ports, ({}, {"tls": {"ca": str(DATA / "roots.pem"), "name": "api.test"}})):
            with Gateway({"a": {"endpoints": [endpoint(port)], "http2": True, "health": {"interval_ms": 200}} | tls}, [{"backends": to("a")}], log={"access": "off"}) as g:
                for options in ([f"127.0.0.1:{g.http}"], [f"127.0.0.1:{g.https}", DATA / "ca.pem", "localhost"]):
                    r = subprocess.run([interop, "client", *options], capture_output=True, text=True, timeout=90)
                    assert r.returncode == 0 and r.stdout.count("ok  ") == 11, r.stdout + r.stderr
    finally:
        for s in servers:
            s.kill()


@test("http2")
def requests_like_any_other():
    a, b = Secure(said="a"), Backend("b", keep=True)
    rules = [{"matches": [{"path": "/b"}], "backends": to("b"), "rewrite": {"prefix": "/c"}, "response_headers": {"set": {"x-new": "1"}}, "request_headers": {"set": {"x-up": "2"}}},
             {"matches": [{"path": "/to"}], "redirect": {"path": "/x"}}, {"matches": [{"path": "/a"}], "backends": to("a")}, {"matches": [{"path": "/n"}], "backends": to("a")}]
    with Gateway({"a": over_tls(a), "b": [b]}, rules, log={"access": "json"}) as g:
        for scheme in ("https", "http"):
            assert curl(g, scheme=scheme, path="/b/x?y") == ("200", "2", b"b")
            method, path, headers = b.seen[-1][:3]
            headers = dict(headers)
            assert path == "/c/x?y" and headers["x-up"] == "2" and headers["X-Forwarded-Proto"] == scheme and headers["Host"].startswith("localhost"), b.seen[-1]
            assert b"x-new: 1" in curl(g, "-i", scheme=scheme, path="/b")[2]
            status, _, out = curl(g, "-i", scheme=scheme, path="/to")
            assert status == "302" and f"location: {scheme}://localhost".encode() in out and b"connection:" not in out.lower(), out
            assert curl(g, scheme=scheme, path="/nowhere")[0] == "404"
            assert curl(g, "-I", scheme=scheme, path="/a")[0] in ("200", "501")
            body = os.urandom(3000000)
            (DATA / "body").write_bytes(body)
            for more in ([], ["-H", "Transfer-Encoding: chunked"]):
                status, version, got = curl(g, "--data-binary", f"@{DATA / 'body'}", *more, scheme=scheme, path="/a")
                assert (status, version, got.decode()) == ("200", "2", hashlib.sha256(body).hexdigest()) or more, (status, version, got[:200])
            # Many at once over one connection, each large enough to need the windows. Not without TLS, where curl 7.88 fails
            # at this with any server.
            if scheme == "http":
                continue
            urls = [f"{scheme}://localhost:{g.http if scheme == 'http' else g.https}/n/{100000 + n}" for n in range(60)]
            r = subprocess.run(["curl", "-sS", "-Z", "--parallel-max", "60", "--cacert", DATA / "ca.pem", "--http2-prior-knowledge" if scheme == "http" else "--http2",
                                "-w", "%{size_download} %{http_code} %{num_connects}\n", *sum((["-o", "/dev/null", u] for u in urls), [])], capture_output=True, text=True, timeout=60)
            sizes = sorted(int(x.split()[0]) for x in r.stdout.splitlines())
            assert sizes == [100000 + n for n in range(60)], (r.stdout[-300:], r.stderr[-300:])
        soon(lambda: len(log_lines(g)) >= 70)
        line = [x for x in log_lines(g) if x["path"] == "/b/x"][0]
        assert line["status"] == 200 and line["method"] == "GET" and line["sent"] > 1 and line["attempts"] == 1, line


@test("http2")
def can_be_turned_off():
    a = Backend("a")
    g = Gateway({"a": [a]}, [{"backends": to("a")}], start=False)
    for x in g.conf["listeners"]:
        x["http2"] = False
    with g:
        g.start_again()
        assert curl(g) == ("200", "1.1", b"a")
        f = Frames(g)
        assert f.s.recv(100).startswith(b"HTTP/1.1 400")


@test("http2")
def floods_hurt_only_themselves():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], log={"access": "off"}) as g:
        def size():
            return int(re.search(r"VmRSS:\s+(\d+)", pathlib.Path(f"/proc/{g.proc.pid}/status").read_text())[1])

        def push(f, data, times):
            """Sends data again and again until the gateway has had enough. Returns the code that it says so with."""
            try:
                for _ in range(times):
                    f.s.sendall(data)
            except OSError:
                pass
            f.s.settimeout(10)
            try:
                while x := f.next():
                    if x[0] == 7:
                        return struct.unpack(">I", x[3][4:8])[0]
            except OSError:
                pass
            return None
        frame, pack = Frames.frame, Frames.pack
        ask = pack((":method", "GET"), (":scheme", "http"), (":path", "/slow"), (":authority", "h"))
        before = size()
        # Rapid Reset: a stream opened and given up at once, 50,000 times.
        f = Frames(g)
        got = push(f, b"".join(frame(1, 5, 2 * i + 1, ask) + frame(3, 0, 2 * i + 1, b"\0\0\0\x08") for i in range(50000)), 1)
        assert got in (11, None), got
        assert len([x for x in a.seen if x[1] == "/slow"]) < 2000, len(a.seen)
        for what, data in {"pings": frame(6, 0, 0, b"12345678") * 1000, "settings": frame(4, 0, 0, b"\0\4\0\1\0\0") * 1000, "priorities": frame(2, 0, 1, b"\0\0\0\0\1") * 1000,
                           "unknown frames": frame(77, 0, 0, b"") * 1000, "window updates": frame(8, 0, 0, b"\0\0\0\1") * 1000}.items():
            assert push(Frames(g), data, 100) in (11, None), what
        f = Frames(g)
        f.ask(1, method="POST", end=False)
        assert push(f, frame(0, 0, 1) * 1000, 100) in (11, None)
        # Headers without end, in many frames, and packed so that a little becomes a lot.
        f = Frames(g)
        f.send(1, 1, 1, ask)
        assert push(f, frame(9, 0, 1, pack(("a", "b" * 1000))), 5000) in (11, None)
        f = Frames(g)
        big = b"\x40" + pack(("x-big", "y" * 4000))[1:]
        f.send(1, 5, 1, ask + big + b"\xbe" * 5000)
        head, _ = f.answer(1)
        assert b"431" in head, head
        f.ask(3)
        assert f.answer(3)[1] == b"a"
        # Somebody who asks for much and reads nothing.
        for _ in range(20):
            f = Frames(g, b"\0\4\x7f\xff\xff\xff")
            for i in range(100):
                f.ask(2 * i + 1, "/big")
        assert curl(g)[0] == "200" and g.ask().status == 200
        time.sleep(1)
        assert size() - before < 200000, (before, size())


@test("http2")
def careful_with_clients():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], timeouts={"progress_ms": 1500, "idle_ms": 1500}) as g:
        for tls in (False, True):
            f = Frames(g, tls=tls)
            # A body that is shorter or longer than it says, and a line break in a value.
            for n, bodies in enumerate(([b"abc"], [b"abc", b"defg"])):
                f.ask(2 * n + 1, method="POST", more=[("content-length", "5")], end=False)
                for i, body in enumerate(bodies):
                    f.send(0, int(i == len(bodies) - 1), 2 * n + 1, body)
                assert f.answer(2 * n + 1) == 1, n
            seen = len(a.seen)
            for n, more in enumerate(([("x", "a\r\nEvil: 1")], [("X-Up", "a")], [("connection", "close")], [("te", "gzip")], [("transfer-encoding", "chunked")], [(":late", "a")], [("host", "other")], [("x", " a")])):
                f.ask(2 * n + 101, more=more)
                assert f.answer(2 * n + 101) == 1, more
            f.ask(201, path="/x HTTP/1.1\r\nEvil: 1")
            assert f.answer(201) == 1
            f.ask(203, more=[("cookie", "a=1"), ("cookie", "b=2"), ("te", "trailers")])
            assert f.answer(203)[1] == b"a" and dict(a.seen[-1][2])["cookie"] == "a=1; b=2"
            assert not any("Evil" in str(x) for x in a.seen), a.seen[seen:]
            # A window of one byte gets the answer in pieces of one byte.
            slow = Frames(g, b"\0\4\0\0\0\1", tls=tls)
            slow.ask(1)
            assert slow.answer(1)[1] == b"a"
            # Whoever stops in the middle of a request, or says nothing more, is let go.
            f.ask(205, method="POST", more=[("content-length", "5")], end=False)
            start = time.time()
            assert f.answer(205) is not None and time.time() - start < 6
            while x := f.next():
                pass
            assert time.time() - start < 9


@test("http2")
def too_many_streams_harm_no_others():
    a = Backend("a", keep=True)
    with Gateway({"a": [a]}, [{"backends": to("a")}], log={"access": "off"}) as g:
        f = Frames(g)
        ids = range(1, 801, 2)
        head = f.pack((":method", "POST"), (":scheme", "http"), (":path", "/"), (":authority", "h"))
        f.s.sendall(b"".join(f.frame(1, 4, n, head) for n in ids))
        # The bodies come after some of the streams were refused, which is no mistake.
        time.sleep(0.5)
        f.s.sendall(b"".join(f.frame(0, 1, n, b"x") for n in ids))
        ended, refused = set(), set()
        while len(ended) + len(refused) < len(ids):
            x = f.next()
            assert x and x[0] in (0, 1, 3), (x, len(ended), len(refused))
            if x[0] == 3:
                assert x[3] == b"\0\0\0\7", x
                refused.add(x[2])
            elif x[1] & 1:
                ended.add(x[2])
        assert len(ended) >= 128 and len(refused) > 100 and not ended & refused, (len(ended), len(refused))
        # Also a long time after.
        for n in range(1001, 2201, 2):
            f.ask(n)
            assert f.answer(n)[1] == b"a", n
        f.send(0, 1, max(refused), b"x")
        f.ask(2201)
        assert f.answer(2201)[1] == b"a"


@test("http2")
def answers_that_come_before_the_request_is_whole():
    interop, port = tool("interop"), free_port()
    server = subprocess.Popen([interop, "web", f"127.0.0.1:{port}"])
    dying = socket.create_server(("127.0.0.1", 0))

    def die():
        while True:
            c, _ = dying.accept()
            while c.recv(65536).startswith(b"GET"):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            time.sleep(0.2)
            c.close()
    threading.Thread(target=die, daemon=True).start()
    try:
        wait_for(port)
        rules = [{"matches": [{"path": "/dying"}], "backends": to("dying")}, {"backends": to("web")}]
        with Gateway({"web": {"endpoints": [endpoint(port)], "http2": True}, "dying": {"endpoints": [endpoint(dying.getsockname()[1])]}}, rules, log={"access": "off"}) as g:
            # The backend goes away in the middle of the upload. The client has to hear of it.
            f = Frames(g)
            for n in (1, 3, 7, 11):
                # Also over a connection that was used before.
                if n > 3:
                    f.ask(n - 2, "/dying")
                    assert isinstance(f.answer(n - 2), tuple)
                f.ask(n, "/dying", "POST", end=False)
                f.send(0, 0, n, b"abc")
                got = f.answer(n)
                assert isinstance(got, tuple) and got[1].startswith(b"502"), got
            # The backend answers without reading, and wants no more of the request. The client is slow to take the answer.
            f = Frames(g, b"\0\4\0\0\0\x64")
            f.ask(1, "/bytes?90000", "POST", end=False)
            f.send(0, 0, 1, b"abc")
            time.sleep(0.3)
            for _ in range(5):
                f.send(0, 0, 1, b"x" * 1000)
                time.sleep(0.05)
            f.send(8, 0, 1, struct.pack(">I", 1000000))
            f.send(8, 0, 0, struct.pack(">I", 1000000))
            got = f.answer(1)
            assert isinstance(got, tuple) and got[1] == b"x" * 90000, got if isinstance(got, int) else len(got[1])
    finally:
        server.kill()


@test("http2")
def backends_with_http2():
    interop = tool("interop")
    port = free_port()
    server = subprocess.Popen([interop, "web", f"127.0.0.1:{port}"])
    silent = socket.create_server(("127.0.0.1", 0))
    try:
        wait_for(port)
        service = {"endpoints": [endpoint(port)], "http2": True, "health": {"path": "/health", "interval_ms": 100}}
        rules = [{"matches": [{"path": "/silent"}], "backends": to("silent")}, {"backends": to("a")}]
        with Gateway({"a": service, "silent": {"endpoints": [endpoint(silent.getsockname()[1])], "http2": True}}, rules, timeouts={"connect_ms": 500}) as g:
            for scheme in ("http", "https"):
                c = g.client(scheme)
                for size in (0, 1, 70000, 3000000):
                    r = g.ask(path=f"/bytes?{size}", c=c)
                    assert r.status == 200 and r.body == b"x" * size and r.headers["Proto"] == "HTTP/2.0", (size, r.status, len(r.body))
                    body = os.urandom(size)
                    r = g.ask("POST", "/hash", body=body, c=c)
                    assert r.body.decode() == hashlib.sha256(body).hexdigest(), (size, r.status, r.body)
                assert g.ask(path="/status?503", c=c).status == 503 and g.ask(path="/status?204", c=c).status == 204
                assert g.ask("HEAD", "/bytes?5", c=c).headers["Content-Length"] == "5"
                assert curl(g, scheme=scheme, path="/bytes?100000")[:2] == ("200", "2")
            # 400 at once share a few connections.
            with concurrent.futures.ThreadPoolExecutor(100) as pool:
                assert all(r.status == 200 for r in pool.map(lambda _: g.ask(path="/bytes?1000"), range(400)))
            made = int(g.ask(path="/connections").body)
            assert made < 60, made
            # A backend that takes the connection and says nothing.
            start = time.time()
            assert g.ask(path="/silent").status == 502 and time.time() - start < 4
            # It goes away and comes back.
            server.kill()
            server.wait()
            soon(lambda: g.ask(path="/bytes?1").status in (502, 503))
            server = subprocess.Popen([interop, "web", f"127.0.0.1:{port}"])
            soon(lambda: g.ask(path="/bytes?1").status == 200, 15)
    finally:
        server.kill()


@test("http2")
def reloads_and_stops_gently():
    a, b = Backend("a", keep=True), Backend("b", keep=True)
    with Gateway({"a": [a], "b": [b]}, [{"backends": to("a")}], timeouts={"drain_ms": 1000}) as g:
        f = Frames(g)
        f.ask(1)
        assert f.answer(1)[1] == b"a"
        g.reload(routes=[{"name": "all", "rules": [{"backends": to("b")}]}])
        f.ask(3)
        assert f.answer(3)[1] == b"b"
        f.ask(5, "/slow")
        time.sleep(0.2)
        g.proc.send_signal(signal.SIGTERM)
        # It says goodbye, and still answers what was asked.
        kinds = []
        while x := f.next():
            kinds.append(x[0])
        assert 7 in kinds and 0 in kinds, kinds
        assert g.proc.wait(8) == 0


def main():
    groups = [a for a in sys.argv[1:] if a in TESTS] or list(TESTS)
    only = [a for a in sys.argv[1:] if a not in TESTS]
    for g in TESTS:
        TESTS[g] = [f for f in TESTS[g] if not only or f.__name__ in only]
    for name in dict.fromkeys({"tls": "tls_echo", "client": "tls_get", "proxy": "main", "gateway": "main", "http2": "main"}[g] for g in groups):
        build(name)
    failed = skipped = 0
    try:
        for g in groups:
            for f in TESTS[g]:
                start = time.time()
                try:
                    f()
                    print(f"PASS  {g}/{f.__name__} ({time.time() - start:.1f}s)", flush=True)
                except Skip as why:
                    skipped += 1
                    print(f"SKIP  {g}/{f.__name__}: {why}", flush=True)
                except Exception:
                    failed += 1
                    print(f"FAIL  {g}/{f.__name__}\n{traceback.format_exc()}", flush=True)
    finally:
        if ECHO:
            ECHO[1].kill()
        if LB:
            LB.proc.kill()
        Gateway.kill_all()
    print(f"{sum(len(TESTS[g]) for g in groups) - failed - skipped} passed, {failed} failed, {skipped} skipped")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
