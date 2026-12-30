"""Who the client is, and which certificate it gets."""
import os
import socket
import ssl
import struct
import subprocess
import time

from harness import Backend, DATA, Frames, Gateway, ask, client, context, free_port, log_lines, soon, test, to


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
