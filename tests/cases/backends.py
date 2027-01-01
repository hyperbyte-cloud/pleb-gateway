"""Backends with IPv6, with HTTPS, and by name."""
import hashlib
import http.client
import http.server
import os
import socket
import time

from harness import (
    Backend, DATA, Gateway, HEALTH, Names, Secure, Skip, context, free_port, log_lines, on_both, over_tls, soon,
    test, to,
)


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
    a.close()  # Others mean 127.0.0.1 when they say localhost.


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
