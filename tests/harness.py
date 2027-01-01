"""What the tests share: backends, a gateway to try, other servers, and how to find both."""
import base64
import collections
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import select
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import warnings

DIR = pathlib.Path(__file__).parent.parent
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
    subprocess.run([PLEB, "build", f"src/{'main' if name == 'main' else 'tools/' + name}.pleb", "-O2", "--no-cache", "-o", str(out)], cwd=DIR, check=True)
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


def https(port, timeout=10):
    """A client for https://localhost. It asks 127.0.0.1, as another server may have the same port of ::1."""
    c = http.client.HTTPSConnection("localhost", port, timeout=timeout, context=context())
    c._create_connection = lambda address, *more: socket.create_connection(("127.0.0.1", address[1]), *more)
    return c


def read_exactly(s, n):
    out = b""
    while len(out) < n:
        got = s.recv(min(65536, n - len(out)))
        assert got, f"closed after {len(out)} of {n} bytes"
        out += got
    return out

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
            try:
                c, _ = self.sock.accept()
            except OSError:  # See close().
                self.sock.close()
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def close(self):
        """Takes no more connections, and gives its port back."""
        self.sock.shutdown(socket.SHUT_RDWR)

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


LB = None


def lb():
    global LB
    if LB is None:
        LB = Balancer()
    assert LB.proc.poll() is None, "the load balancer died"
    return LB


def client(scheme):
    if scheme == "http":
        return http.client.HTTPConnection("127.0.0.1", lb().http, timeout=10)
    c = https(lb().https)
    return c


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
        return https(self.https, timeout)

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


def on_both(f):
    def run():
        for scheme in ("http", "https"):
            f(scheme)
    run.__name__ = f.__name__
    return run
HEALTH = {"path": "/health", "interval_ms": 100, "timeout_ms": 300}


def bodies(g, n=20):
    c = g.client()
    return {g.ask(c=c).body for _ in range(n)}


def soon(what, seconds=5):
    end = time.time() + seconds
    while not what():
        assert time.time() < end, "it never happened"
        time.sleep(0.02)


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


def log_lines(g):
    return [json.loads(line) for line in g.said("out").splitlines()]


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


def tool(name):
    path = DIR / "bin" / name
    if not path.exists():
        raise Skip(f"no bin/{name}")
    return path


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
