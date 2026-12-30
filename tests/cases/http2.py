"""HTTP/2 and gRPC. For some of it bin has to have interop (go build in tests/interop) and h2spec."""
import concurrent.futures
import hashlib
import os
import pathlib
import re
import signal
import socket
import struct
import subprocess
import threading
import time

from harness import (
    Backend, DATA, Frames, Gateway, Secure, ask, bodies, endpoint, free_port, log_lines, over_tls, soon, test, to,
    tool, wait_for,
)


def curl(g, *options, scheme="https", path="/", version="--http2"):
    """Returns the status, the version, and the body."""
    if scheme == "http" and version == "--http2":
        version = "--http2-prior-knowledge"
    r = subprocess.run(["curl", "-sS", "-m", "20", version, "--cacert", DATA / "ca.pem", "-w", "\n%{http_code} %{http_version}", *options,
                        f"{scheme}://localhost:{g.http if scheme == 'http' else g.https}{path}"], capture_output=True)
    body, _, end = r.stdout.rpartition(b"\n")
    assert r.returncode == 0, r.stderr
    return *end.decode().split(), body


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
