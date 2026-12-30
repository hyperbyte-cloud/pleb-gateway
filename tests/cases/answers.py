"""Other sites (CORS), sticky cookies and compression."""
import collections
import gzip
import hashlib
import http.client
import http.server
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
import zlib

from harness import Backend, DATA, Frames, Gateway, ask, basic, endpoint, free_port, test, to, user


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
